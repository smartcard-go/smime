package smime

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
)

// rawHeader represents a single unfolded/raw RFC 5322 header field preserving
// its exact original name casing and folded continuation lines.
type rawHeader struct {
	name  string // original field name before ':'
	lower string // lowercase field name
	value string // unfolded value (for inspection)
	raw   string // complete raw header block without trailing CRLF
}

// rawMessage splits an RFC 5322 message into raw headers and raw body bytes
// after CRLF canonicalization.
type rawMessage struct {
	headers []rawHeader
	body    []byte
}

// canonicalizeCRLF converts all line endings (bare LF or bare CR) to CRLF per
// RFC 8551 §3.1.1 without altering existing CRLF sequences.
func canonicalizeCRLF(in []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(in) + len(in)/32)
	for i := 0; i < len(in); i++ {
		switch in[i] {
		case '\r':
			out.WriteString("\r\n")
			if i+1 < len(in) && in[i+1] == '\n' {
				i++
			}
		case '\n':
			out.WriteString("\r\n")
		default:
			out.WriteByte(in[i])
		}
	}
	return out.Bytes()
}

// parseRawMessage canonicalizes line endings to CRLF and parses RFC 5322
// headers while preserving exact raw header text and body bytes.
func parseRawMessage(msg []byte) (*rawMessage, error) {
	return parseRawMessageExact(canonicalizeCRLF(msg))
}

// parseRawMessageExact parses a message whose line endings are already CRLF
// (or preserves exact body bytes when verifying detached signatures).
func parseRawMessageExact(msg []byte) (*rawMessage, error) {
	var headerBlock, body []byte
	crlfIdx := bytes.Index(msg, []byte("\r\n\r\n"))
	lfIdx := bytes.Index(msg, []byte("\n\n"))
	switch {
	case bytes.HasPrefix(msg, []byte("\r\n")):
		body = msg[2:]
	case bytes.HasPrefix(msg, []byte("\n")):
		body = msg[1:]
	case crlfIdx >= 0 && (lfIdx < 0 || crlfIdx < lfIdx):
		headerBlock = canonicalizeCRLF(msg[:crlfIdx])
		body = msg[crlfIdx+4:]
	case lfIdx >= 0:
		headerBlock = canonicalizeCRLF(msg[:lfIdx])
		body = msg[lfIdx+2:]
	default:
		headerBlock = canonicalizeCRLF(msg)
	}

	var headers []rawHeader
	if len(headerBlock) > 0 {
		lines := bytes.Split(headerBlock, []byte("\r\n"))
		for _, line := range lines {
			if len(line) == 0 {
				continue
			}
			if line[0] == ' ' || line[0] == '\t' {
				if len(headers) == 0 {
					return nil, fmt.Errorf("%w: leading folded header line", ErrMalformed)
				}
				last := &headers[len(headers)-1]
				last.raw += "\r\n" + string(line)
				last.value += " " + strings.TrimSpace(string(line))
				continue
			}
			colon := bytes.IndexByte(line, ':')
			if colon <= 0 {
				return nil, fmt.Errorf("%w: malformed header line %q", ErrMalformed, string(line))
			}
			name := strings.TrimSpace(string(line[:colon]))
			val := strings.TrimSpace(string(line[colon+1:]))
			headers = append(headers, rawHeader{
				name:  name,
				lower: strings.ToLower(name),
				value: val,
				raw:   string(line),
			})
		}
	}

	return &rawMessage{
		headers: headers,
		body:    body,
	}, nil
}

func (m *rawMessage) get(name string) string {
	lower := strings.ToLower(name)
	for _, h := range m.headers {
		if h.lower == lower {
			return h.value
		}
	}
	return ""
}

func isMIMEEntityHeader(lower string) bool {
	return strings.HasPrefix(lower, "content-")
}

// splitOuterAndEntity separates transport headers (From, To, Subject, Date,
// Message-ID, etc.) from the inner MIME entity (Content-* headers + body).
// If no Content-Type header is present, the entity defaults to
// text/plain; charset="utf-8".
func (m *rawMessage) splitOuterAndEntity() (outer []rawHeader, entity []byte) {
	var mimeHeaders []rawHeader
	hasCT := false
	for _, h := range m.headers {
		if h.lower == "mime-version" {
			continue
		}
		if isMIMEEntityHeader(h.lower) {
			if h.lower == "content-type" {
				hasCT = true
			}
			mimeHeaders = append(mimeHeaders, h)
		} else {
			outer = append(outer, h)
		}
	}

	var buf bytes.Buffer
	if !hasCT {
		buf.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\n")
	}
	for _, h := range mimeHeaders {
		buf.WriteString(h.raw)
		buf.WriteString("\r\n")
	}
	buf.WriteString("\r\n")
	buf.Write(m.body)
	return outer, buf.Bytes()
}

// serialize rebuilds the full canonical RFC 5322 message.
func (m *rawMessage) serialize() []byte {
	var buf bytes.Buffer
	for _, h := range m.headers {
		buf.WriteString(h.raw)
		buf.WriteString("\r\n")
	}
	buf.WriteString("\r\n")
	buf.Write(m.body)
	return buf.Bytes()
}

// wrapProtectedHeaders wraps the entire canonical RFC 5322 message inside an
// RFC 9788 message/rfc822; forwarded="no" MIME entity. When obscureSubject is
// true (for encrypted envelopes), outer Subject is replaced by placeholder.
func wrapProtectedHeaders(m *rawMessage, obscureSubject bool, placeholder string) (outer []rawHeader, entity []byte) {
	if placeholder == "" {
		placeholder = "..."
	}
	for _, h := range m.headers {
		if h.lower == "mime-version" || isMIMEEntityHeader(h.lower) {
			continue
		}
		if obscureSubject && h.lower == "subject" {
			outer = append(outer, rawHeader{
				name:  "Subject",
				lower: "subject",
				value: placeholder,
				raw:   "Subject: " + placeholder,
			})
			continue
		}
		outer = append(outer, h)
	}

	var buf bytes.Buffer
	buf.WriteString("Content-Type: message/rfc822; forwarded=\"no\"\r\n\r\n")
	buf.Write(m.serialize())
	return outer, buf.Bytes()
}

// unwrapProtectedHeaders checks whether entity is an RFC 9788 wrapped
// message/rfc822; forwarded="no" entity. If so, it returns the inner RFC 5322
// message bytes and true.
func unwrapProtectedHeaders(entity []byte) ([]byte, bool, error) {
	parsed, err := parseRawMessage(entity)
	if err != nil {
		return nil, false, err
	}
	ct := parsed.get("Content-Type")
	if ct == "" {
		return nil, false, nil
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return nil, false, nil
	}
	if strings.EqualFold(mediaType, "message/rfc822") && strings.EqualFold(params["forwarded"], "no") {
		return parsed.body, true, nil
	}
	return nil, false, nil
}

// mergeOuterWithEntity recombines outer transport headers with an inner MIME
// entity (its Content-* headers and body) into a complete RFC 5322 message.
func mergeOuterWithEntity(outer []rawHeader, entity []byte) ([]byte, error) {
	inner, err := parseRawMessage(entity)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	for _, h := range outer {
		if h.lower == "mime-version" || isMIMEEntityHeader(h.lower) {
			continue
		}
		buf.WriteString(h.raw)
		buf.WriteString("\r\n")
	}
	buf.WriteString("MIME-Version: 1.0\r\n")
	for _, h := range inner.headers {
		if h.lower == "mime-version" {
			continue
		}
		buf.WriteString(h.raw)
		buf.WriteString("\r\n")
	}
	buf.WriteString("\r\n")
	buf.Write(inner.body)
	return buf.Bytes(), nil
}

// formatBase64 wraps base64-encoded bytes at 76 characters per line with CRLF
// endings per RFC 2045 §6.8.
func formatBase64(der []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(der)
	const lineLen = 76
	var buf bytes.Buffer
	buf.Grow(len(enc) + (len(enc)/lineLen+1)*2)
	for i := 0; i < len(enc); i += lineLen {
		end := min(i+lineLen, len(enc))
		buf.WriteString(enc[i:end])
		buf.WriteString("\r\n")
	}
	return buf.Bytes()
}

// decodeMIMEBody decodes a MIME entity body according to its
// Content-Transfer-Encoding header (base64, quoted-printable, or 7bit/8bit/binary).
func decodeMIMEBody(body []byte, cte string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		cleaned := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, body)
		out, err := base64.StdEncoding.DecodeString(string(cleaned))
		if err != nil {
			return nil, fmt.Errorf("%w: base64 decode: %w", ErrMalformed, err)
		}
		return out, nil
	case "quoted-printable":
		out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		if err != nil {
			return nil, fmt.Errorf("%w: quoted-printable decode: %w", ErrMalformed, err)
		}
		return out, nil
	case "", "7bit", "8bit", "binary":
		return body, nil
	default:
		return nil, fmt.Errorf("%w: unsupported Content-Transfer-Encoding %q", ErrMalformed, cte)
	}
}

func randomBoundary() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("smime: generate boundary: %w", err)
	}
	return "smime-" + hex.EncodeToString(b[:]), nil
}

// extractEmailAddresses parses an RFC 5322 address header (e.g. From) into
// lowercase bare email addresses.
func extractEmailAddresses(headerVal string) ([]string, error) {
	if strings.TrimSpace(headerVal) == "" {
		return nil, nil
	}
	addrs, err := mail.ParseAddressList(headerVal)
	if err != nil {
		addr, singleErr := mail.ParseAddress(headerVal)
		if singleErr != nil {
			return nil, fmt.Errorf("%w: invalid address header %q: %w", ErrMalformed, headerVal, err)
		}
		addrs = []*mail.Address{addr}
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, strings.ToLower(strings.TrimSpace(a.Address)))
	}
	return out, nil
}
