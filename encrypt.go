package smime

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/smartcard-go/cms"
)

// EncryptOptions configures [Encrypt].
type EncryptOptions struct {
	// Cipher selects AES-256-CBC (default), AES-128-CBC, AES-256-GCM, or
	// AES-128-GCM. GCM ciphers emit RFC 5083 AuthEnvelopedData with
	// smime-type=authEnveloped-data; CBC ciphers emit RFC 5652 EnvelopedData
	// with smime-type=enveloped-data.
	Cipher cms.ContentCipher

	// UsePKCS1v15 selects legacy RSAES-PKCS1-v1_5 key transport instead of
	// RSAES-OAEP SHA-256 for RSA recipients.
	UsePKCS1v15 bool

	// ProtectHeaders enables RFC 9788 header protection: the entire original
	// RFC 5322 message (including real Subject) is wrapped in
	// message/rfc822; forwarded="no" inside the encrypted payload, and the
	// outer Subject header is replaced with PlaceholderSubject (default "...").
	ProtectHeaders bool

	// PlaceholderSubject is the outer Subject value used when ProtectHeaders is
	// true. Empty defaults to "..." per RFC 9788 §5.2.
	PlaceholderSubject string
}

// Encrypt encrypts an RFC 5322 email message for one or more recipient
// certificates, returning an S/MIME 4.0 application/pkcs7-mime message.
func Encrypt(msg []byte, recipients []*x509.Certificate, opts EncryptOptions) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("smime: encrypt requires at least one recipient certificate")
	}
	parsed, err := parseRawMessage(msg)
	if err != nil {
		return nil, err
	}

	var outer []rawHeader
	var innerEntity []byte
	if opts.ProtectHeaders {
		outer, innerEntity = wrapProtectedHeaders(parsed, true, opts.PlaceholderSubject)
	} else {
		outer, innerEntity = parsed.splitOuterAndEntity()
	}

	der, err := cms.Encrypt(innerEntity, recipients, cms.EncryptOptions{
		Cipher:      opts.Cipher,
		UsePKCS1v15: opts.UsePKCS1v15,
	})
	if err != nil {
		return nil, fmt.Errorf("smime: cms encrypt: %w", err)
	}

	smimeType := "enveloped-data"
	if opts.Cipher == cms.AES256GCM || opts.Cipher == cms.AES128GCM {
		smimeType = "authEnveloped-data"
	}
	return buildPKCS7MimeMessage(outer, smimeType, "smime.p7m", der), nil
}

// SignAndEncryptOptions configures [SignAndEncrypt].
type SignAndEncryptOptions struct {
	Sign    SignOptions
	Encrypt EncryptOptions
}

// SignAndEncrypt performs RFC 8551 §3.6 sign-then-encrypt: the message is
// signed first (covering RFC 9788 protected headers if enabled on either
// SignOptions or EncryptOptions) and the resulting S/MIME signed MIME entity
// is then encrypted for recipients.
func SignAndEncrypt(msg []byte, signerCert *x509.Certificate, signerKey crypto.Signer, recipients []*x509.Certificate, opts SignAndEncryptOptions) ([]byte, error) {
	protect := opts.Sign.ProtectHeaders || opts.Encrypt.ProtectHeaders
	signOpts := opts.Sign
	signOpts.ProtectHeaders = protect

	signedMsg, err := Sign(msg, signerCert, signerKey, signOpts)
	if err != nil {
		return nil, err
	}

	// Encrypt the signed MIME entity while obscuring the outer Subject if
	// RFC 9788 header protection was requested (the full original headers are
	// already protected inside the signed message/rfc822 payload).
	parsedSigned, err := parseRawMessage(signedMsg)
	if err != nil {
		return nil, err
	}
	outer, signedEntity := parsedSigned.splitOuterAndEntity()
	if protect {
		placeholder := opts.Encrypt.PlaceholderSubject
		if placeholder == "" {
			placeholder = "..."
		}
		for i := range outer {
			if outer[i].lower == "subject" {
				outer[i].value = placeholder
				outer[i].raw = "Subject: " + placeholder
			}
		}
	}

	der, err := cms.Encrypt(signedEntity, recipients, cms.EncryptOptions{
		Cipher:      opts.Encrypt.Cipher,
		UsePKCS1v15: opts.Encrypt.UsePKCS1v15,
	})
	if err != nil {
		return nil, fmt.Errorf("smime: cms encrypt: %w", err)
	}

	smimeType := "enveloped-data"
	if opts.Encrypt.Cipher == cms.AES256GCM || opts.Encrypt.Cipher == cms.AES128GCM {
		smimeType = "authEnveloped-data"
	}
	return buildPKCS7MimeMessage(outer, smimeType, "smime.p7m", der), nil
}
