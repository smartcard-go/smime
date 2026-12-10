package smime

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/smartcard-go/cms"
)

// SignOptions configures [Sign].
type SignOptions struct {
	// Hash selects the digest algorithm (default: crypto.SHA256).
	// Supported values are crypto.SHA256, crypto.SHA384, and crypto.SHA512.
	Hash crypto.Hash

	// Opaque emits an application/pkcs7-mime (smime-type=signed-data) message
	// instead of the default detached multipart/signed (RFC 8551 §3.4.3.2).
	Opaque bool

	// ProtectHeaders enables RFC 9788 header protection by wrapping the
	// complete RFC 5322 message in message/rfc822; forwarded="no" before
	// signing so headers such as From, To, Subject, and Date are covered by
	// the cryptographic signature.
	ProtectHeaders bool

	// Certificates carries additional intermediate certificates to include in
	// the CMS SignedData alongside the signer certificate.
	Certificates []*x509.Certificate

	// SigningTime sets the signingTime attribute. Zero defaults to time.Now().UTC().
	SigningTime time.Time

	// OmitSMIMECapabilities omits the SMIMECapabilities signed attribute.
	OmitSMIMECapabilities bool

	// ExtraAttributes appends custom signed attributes to the CMS SignerInfo.
	ExtraAttributes []cms.Attribute
}

// Sign signs an RFC 5322 email message using cert and key (any [crypto.Signer],
// including a PIV smart card key).
//
// By default, Sign produces a detached multipart/signed S/MIME 4.0 message
// (RFC 8551 §3.4.3.2) whose signed entity is CRLF-canonicalized. Set
// opts.Opaque for application/pkcs7-mime (smime-type=signed-data), and
// opts.ProtectHeaders for RFC 9788 header protection.
func Sign(msg []byte, cert *x509.Certificate, key crypto.Signer, opts SignOptions) ([]byte, error) {
	if cert == nil || key == nil {
		return nil, errors.New("smime: signer certificate and key are required")
	}
	hashAlg := opts.Hash
	if hashAlg == 0 {
		hashAlg = crypto.SHA256
	}
	micalg, err := micalgOf(hashAlg)
	if err != nil {
		return nil, err
	}

	parsed, err := parseRawMessage(msg)
	if err != nil {
		return nil, err
	}

	var outer []rawHeader
	var signedEntity []byte
	if opts.ProtectHeaders {
		outer, signedEntity = wrapProtectedHeaders(parsed, false, "")
	} else {
		outer, signedEntity = parsed.splitOuterAndEntity()
	}

	attrs, err := buildSignedAttributes(cert, opts)
	if err != nil {
		return nil, err
	}

	certs := make([]*x509.Certificate, 0, 1+len(opts.Certificates))
	certs = append(certs, cert)
	certs = append(certs, opts.Certificates...)

	sigDER, err := cms.Sign(signedEntity, cert, key, cms.SignOptions{
		Hash:         hashAlg,
		Detached:     !opts.Opaque,
		Certificates: certs,
		Attributes:   attrs,
	})
	if err != nil {
		return nil, fmt.Errorf("smime: cms sign: %w", err)
	}

	if opts.Opaque {
		return buildPKCS7MimeMessage(outer, "signed-data", "smime.p7m", sigDER), nil
	}
	return buildMultipartSignedMessage(outer, micalg, signedEntity, sigDER)
}

func buildSignedAttributes(cert *x509.Certificate, opts SignOptions) ([]cms.Attribute, error) {
	t := opts.SigningTime
	if t.IsZero() {
		t = time.Now().UTC()
	}
	st, err := cms.SigningTimeAttribute(t)
	if err != nil {
		return nil, fmt.Errorf("smime: signingTime attribute: %w", err)
	}
	sc, err := cms.SigningCertificateV2Attribute(cert)
	if err != nil {
		return nil, fmt.Errorf("smime: signingCertificateV2 attribute: %w", err)
	}
	attrs := make([]cms.Attribute, 0, 3+len(opts.ExtraAttributes))
	attrs = append(attrs, st, sc)
	if !opts.OmitSMIMECapabilities {
		caps, err := cms.SMIMECapabilitiesAttribute()
		if err != nil {
			return nil, fmt.Errorf("smime: smimeCapabilities attribute: %w", err)
		}
		attrs = append(attrs, caps)
	}
	attrs = append(attrs, opts.ExtraAttributes...)
	return attrs, nil
}

func buildMultipartSignedMessage(outer []rawHeader, micalg string, signedEntity, sigDER []byte) ([]byte, error) {
	boundary, err := randomBoundary()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	for _, h := range outer {
		buf.WriteString(h.raw)
		buf.WriteString("\r\n")
	}
	buf.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(&buf, "Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=\"%s\"; boundary=\"%s\"\r\n", micalg, boundary)
	buf.WriteString("\r\n")
	buf.WriteString("This is an S/MIME signed message.\r\n\r\n")

	// Part 1: exact signed MIME entity bytes (CRLF immediately before --boundary belongs to delimiter).
	buf.WriteString("--")
	buf.WriteString(boundary)
	buf.WriteString("\r\n")
	buf.Write(signedEntity)
	buf.WriteString("\r\n--")
	buf.WriteString(boundary)
	buf.WriteString("\r\n")

	// Part 2: detached CMS SignedData signature.
	buf.WriteString("Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n")
	buf.WriteString("Content-Transfer-Encoding: base64\r\n")
	buf.WriteString("Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n")
	buf.Write(formatBase64(sigDER))
	buf.WriteString("--")
	buf.WriteString(boundary)
	buf.WriteString("--\r\n")
	return buf.Bytes(), nil
}

func buildPKCS7MimeMessage(outer []rawHeader, smimeType, filename string, der []byte) []byte {
	var buf bytes.Buffer
	for _, h := range outer {
		buf.WriteString(h.raw)
		buf.WriteString("\r\n")
	}
	buf.WriteString("MIME-Version: 1.0\r\n")
	fmt.Fprintf(&buf, "Content-Type: application/pkcs7-mime; smime-type=%s; name=\"%s\"\r\n", smimeType, filename)
	buf.WriteString("Content-Transfer-Encoding: base64\r\n")
	fmt.Fprintf(&buf, "Content-Disposition: attachment; filename=\"%s\"\r\n\r\n", filename)
	buf.Write(formatBase64(der))
	return buf.Bytes()
}

func micalgOf(h crypto.Hash) (string, error) {
	switch h {
	case crypto.SHA256:
		return "sha-256", nil
	case crypto.SHA384:
		return "sha-384", nil
	case crypto.SHA512:
		return "sha-512", nil
	default:
		return "", fmt.Errorf("smime: unsupported digest algorithm %v (want SHA-256, SHA-384, or SHA-512)", h)
	}
}
