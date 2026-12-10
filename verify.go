package smime

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"mime"
	"slices"
	"strings"
	"time"

	"github.com/smartcard-go/cms"
)

// oidEmailAddress is the legacy PKCS #9 emailAddress attribute OID (1.2.840.113549.1.9.1)
// checked as a fallback when a certificate has no RFC 822 Subject Alternative Name.
var oidEmailAddress = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}

// VerifyOptions configures [Verify].
type VerifyOptions struct {
	// Roots is the set of trusted root CAs for X.509 chain verification.
	// When nil and SkipTrustVerify is false, the system root pool is used.
	Roots *x509.CertPool

	// Intermediates holds additional intermediate certificates for chain
	// building (certificates embedded in the CMS SignedData are also included).
	Intermediates *x509.CertPool

	// Certificates supplies extra candidate signer certificates when the
	// SignedData omits the signer's own certificate.
	Certificates []*x509.Certificate

	// CurrentTime is the reference time for certificate validity checks.
	// Zero uses time.Now().
	CurrentTime time.Time

	// SkipTrustVerify skips X.509 certificate chain validation while still
	// verifying the cryptographic CMS signature and message digest.
	SkipTrustVerify bool

	// SkipSenderCheck skips the RFC 8551 §4.4.2 check that the message's From
	// address matches an email address in the signer's certificate.
	SkipSenderCheck bool
}

// VerifiedMessage is returned by [Verify] after cryptographic (and optional
// trust-chain and sender-binding) verification succeeds.
type VerifiedMessage struct {
	// Message is the complete verified RFC 5322 message (with RFC 9788
	// protected headers unwrapped when ProtectedHeaders is true).
	Message []byte

	// Entity is the exact signed MIME entity bytes (before unwrapping).
	Entity []byte

	// Signers are the verified signer certificates returned by CMS.
	Signers []*x509.Certificate

	// Chains holds the verified X.509 chains per signer when SkipTrustVerify
	// is false.
	Chains [][][]*x509.Certificate

	// Certificates contains all certificates carried in the CMS SignedData.
	Certificates []*x509.Certificate

	// SigningTime is the first signer's signingTime attribute, if present.
	SigningTime time.Time

	// Opaque is true if the message was application/pkcs7-mime (signed-data)
	// rather than detached multipart/signed.
	Opaque bool

	// ProtectedHeaders is true if the signed entity carried RFC 9788 wrapped
	// headers (message/rfc822; forwarded="no").
	ProtectedHeaders bool
}

// Verify verifies an S/MIME signed message (detached multipart/signed or
// opaque application/pkcs7-mime).
func Verify(msg []byte, opts VerifyOptions) (*VerifiedMessage, error) {
	parsed, err := parseRawMessageExact(msg)
	if err != nil {
		return nil, err
	}
	ct := parsed.get("Content-Type")
	if ct == "" {
		return nil, fmt.Errorf("%w: missing Content-Type header", ErrNotSMIME)
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return nil, fmt.Errorf("%w: Content-Type: %w", ErrMalformed, err)
	}

	var signedEntity, sigDER []byte
	var opaque bool

	switch strings.ToLower(mediaType) {
	case "multipart/signed":
		protocol := strings.ToLower(params["protocol"])
		if protocol != "application/pkcs7-signature" && protocol != "application/x-pkcs7-signature" {
			return nil, fmt.Errorf("%w: unsupported multipart/signed protocol %q", ErrNotSMIME, params["protocol"])
		}
		boundary := params["boundary"]
		if boundary == "" {
			return nil, fmt.Errorf("%w: multipart/signed missing boundary", ErrMalformed)
		}
		signedEntity, sigDER, err = parseMultipartSigned(parsed.body, boundary)
		if err != nil {
			return nil, err
		}
	case "application/pkcs7-mime", "application/x-pkcs7-mime":
		opaque = true
		sigDER, err = decodeMIMEBody(parsed.body, parsed.get("Content-Transfer-Encoding"))
		if err != nil {
			return nil, err
		}
		oid, err := cms.ParseContentType(sigDER)
		if err != nil {
			return nil, fmt.Errorf("%w: CMS ContentInfo: %w", ErrMalformed, err)
		}
		if !oid.Equal(cms.OIDSignedData) {
			return nil, fmt.Errorf("%w: pkcs7-mime is not SignedData (OID %v)", ErrNotSMIME, oid)
		}
	default:
		return nil, fmt.Errorf("%w: Content-Type %q is not S/MIME signed", ErrNotSMIME, mediaType)
	}

	sd, err := cms.Parse(sigDER)
	if err != nil {
		return nil, fmt.Errorf("%w: parse SignedData: %w", ErrMalformed, err)
	}

	verifyOpts := cms.VerifyOptions{
		Certificates: opts.Certificates,
	}
	if !opaque {
		verifyOpts.Content = signedEntity
	}

	signers, err := sd.Verify(verifyOpts)
	if err != nil {
		// Retry with CRLF-canonicalized detached entity if the original raw
		// bytes used bare LF (common when messages pass through local files).
		if !opaque {
			canon := canonicalizeCRLF(signedEntity)
			if !bytes.Equal(canon, signedEntity) {
				verifyOpts.Content = canon
				if s2, err2 := sd.Verify(verifyOpts); err2 == nil {
					signers = s2
					signedEntity = canon
					err = nil
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrVerification, err)
		}
	}
	if opaque {
		signedEntity = sd.Content
	}

	// Build verified certificate chains if trust verification is enabled.
	var chains [][][]*x509.Certificate
	if !opts.SkipTrustVerify {
		inter := x509.NewCertPool()
		if opts.Intermediates != nil {
			// x509.CertPool cannot be cloned directly, so verify against a pool
			// containing both opts.Intermediates and sd.Certificates when needed.
			// If opts.Intermediates is provided, clone by passing it if sd has
			// no extra certs; otherwise copy sd.Certificates into a fresh pool
			// and fall back cleanly.
			inter = opts.Intermediates.Clone()
		}
		for _, c := range sd.Certificates {
			inter.AddCert(c)
		}
		now := opts.CurrentTime
		if now.IsZero() {
			now = time.Now()
		}
		chains = make([][][]*x509.Certificate, 0, len(signers))
		for _, signerCert := range signers {
			ch, err := signerCert.Verify(x509.VerifyOptions{
				Roots:         opts.Roots,
				Intermediates: inter,
				CurrentTime:   now,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
			})
			if err != nil {
				return nil, fmt.Errorf("%w: certificate chain for %s: %w", ErrVerification, signerCert.Subject, err)
			}
			chains = append(chains, ch)
		}
	}

	// Extract signingTime from the first signer if present.
	var signingTime time.Time
	if len(sd.Signers) > 0 {
		if attr, ok := sd.Signers[0].Attribute(cms.OIDSigningTime); ok {
			var t time.Time
			if err := attr.Unmarshal(&t); err == nil {
				signingTime = t
			}
		}
	}

	// Reconstruct the verified message, unwrapping RFC 9788 protected headers if present.
	unwrapped, protectedHeaders, err := unwrapProtectedHeaders(signedEntity)
	if err != nil {
		return nil, err
	}
	var verifiedMsg []byte
	if protectedHeaders {
		verifiedMsg = unwrapped
	} else {
		verifiedMsg, err = mergeOuterWithEntity(parsed.headers, signedEntity)
		if err != nil {
			return nil, err
		}
	}

	// Enforce RFC 8551 §4.4.2 From-header <-> signer certificate email binding.
	if !opts.SkipSenderCheck {
		if err := checkSenderBinding(parsed, verifiedMsg, protectedHeaders, signers); err != nil {
			return nil, err
		}
	}

	return &VerifiedMessage{
		Message:          verifiedMsg,
		Entity:           signedEntity,
		Signers:          signers,
		Chains:           chains,
		Certificates:     sd.Certificates,
		SigningTime:      signingTime,
		Opaque:           opaque,
		ProtectedHeaders: protectedHeaders,
	}, nil
}

// parseMultipartSigned slices the exact raw bytes of part 1 (the signed entity)
// and decodes part 2 (the detached CMS signature) without altering line endings
// inside part 1.
func parseMultipartSigned(body []byte, boundary string) (signedEntity, sigDER []byte, err error) {
	// Detect line ending convention used around boundaries (CRLF per RFC 2046,
	// falling back to LF if local files were saved with LF).
	eol := []byte("\r\n")
	delim := []byte("--" + boundary)
	firstDelim := append(append([]byte{}, delim...), eol...)
	idx := bytes.Index(body, firstDelim)
	if idx < 0 {
		eol = []byte("\n")
		firstDelim = append(append([]byte{}, delim...), eol...)
		idx = bytes.Index(body, firstDelim)
	}
	if idx < 0 {
		return nil, nil, fmt.Errorf("%w: opening multipart boundary %q not found", ErrMalformed, boundary)
	}

	part1Start := idx + len(firstDelim)
	midDelim := append(append([]byte{}, eol...), delim...)
	midDelimFull := append(append([]byte{}, midDelim...), eol...)

	part1EndRel := bytes.Index(body[part1Start:], midDelimFull)
	if part1EndRel < 0 {
		return nil, nil, fmt.Errorf("%w: second multipart boundary %q not found", ErrMalformed, boundary)
	}
	signedEntity = body[part1Start : part1Start+part1EndRel]

	part2Start := part1Start + part1EndRel + len(midDelimFull)
	closeDelim := append(append([]byte{}, midDelim...), "--"...)
	part2EndRel := bytes.Index(body[part2Start:], closeDelim)
	if part2EndRel < 0 {
		// Allow missing trailing EOL before closing delimiter.
		altClose := append(append([]byte{}, delim...), "--"...)
		part2EndRel = bytes.Index(body[part2Start:], altClose)
		if part2EndRel < 0 {
			return nil, nil, fmt.Errorf("%w: closing multipart boundary %q not found", ErrMalformed, boundary)
		}
	}
	part2Raw := body[part2Start : part2Start+part2EndRel]

	part2, err := parseRawMessage(part2Raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: signature part: %w", ErrMalformed, err)
	}
	ct := part2.get("Content-Type")
	if ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: signature Content-Type: %w", ErrMalformed, err)
		}
		mt = strings.ToLower(mt)
		if mt != "application/pkcs7-signature" && mt != "application/x-pkcs7-signature" {
			return nil, nil, fmt.Errorf("%w: unexpected signature part Content-Type %q", ErrMalformed, mt)
		}
	}
	sigDER, err = decodeMIMEBody(part2.body, part2.get("Content-Transfer-Encoding"))
	if err != nil {
		return nil, nil, err
	}
	return signedEntity, sigDER, nil
}

func checkSenderBinding(outer *rawMessage, verifiedMsg []byte, protectedHeaders bool, signers []*x509.Certificate) error {
	var checkMsg *rawMessage
	if protectedHeaders {
		var err error
		checkMsg, err = parseRawMessage(verifiedMsg)
		if err != nil {
			return err
		}
	} else {
		checkMsg = outer
	}

	fromAddrs, err := extractEmailAddresses(checkMsg.get("From"))
	if err != nil {
		return err
	}
	if len(fromAddrs) == 0 {
		// No From header (e.g., signing a bare MIME entity): nothing to mismatch.
		return nil
	}

	// If protected headers are used and outer From is also present, ensure they agree.
	if protectedHeaders {
		if outerFrom, err := extractEmailAddresses(outer.get("From")); err == nil && len(outerFrom) > 0 {
			if !slices.Equal(outerFrom, fromAddrs) {
				return fmt.Errorf("%w: outer From %v differs from protected From %v", ErrSenderMismatch, outerFrom, fromAddrs)
			}
		}
	}

	for _, addr := range fromAddrs {
		matched := false
		for _, cert := range signers {
			if certHasEmail(cert, addr) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: %q is not certified by signer", ErrSenderMismatch, addr)
		}
	}
	return nil
}

// certHasEmail reports whether cert certifies addr (case-insensitive) via
// Subject Alternative Name rfc822Name or legacy Subject emailAddress attribute.
func certHasEmail(cert *x509.Certificate, addr string) bool {
	if cert == nil {
		return false
	}
	want := strings.ToLower(strings.TrimSpace(addr))
	for _, e := range cert.EmailAddresses {
		if strings.ToLower(strings.TrimSpace(e)) == want {
			return true
		}
	}
	if len(cert.EmailAddresses) == 0 {
		for _, attr := range cert.Subject.Names {
			if attr.Type.Equal(oidEmailAddress) {
				if s, ok := attr.Value.(string); ok && strings.ToLower(strings.TrimSpace(s)) == want {
					return true
				}
			}
		}
	}
	return false
}
