package smime

import (
	"crypto/x509"
	"fmt"
	"mime"
	"strings"

	"github.com/smartcard-go/cms"
)

// RecipientLookup selects a matching recipient from recipients and returns the
// decryption key ([crypto.Decrypter] for RSA, or [cms.KeyAgreement] /
// *ecdsa.PrivateKey for ECDH).
//
// Returning (nil, nil, nil) signals that no recipient matched and causes
// [Decrypt] to return [ErrNoRecipient].
type RecipientLookup func(recipients []*cms.RecipientInfo) (recipient *cms.RecipientInfo, key any, err error)

// StaticRecipient returns a [RecipientLookup] for a single certificate and
// decryption key.
func StaticRecipient(cert *x509.Certificate, key any) RecipientLookup {
	return func(recipients []*cms.RecipientInfo) (*cms.RecipientInfo, any, error) {
		for _, r := range recipients {
			if r.MatchesCertificate(cert) {
				return r, key, nil
			}
		}
		return nil, nil, nil
	}
}

// DecryptedMessage is returned by [Decrypt].
type DecryptedMessage struct {
	// Message is the reconstructed RFC 5322 message (with RFC 9788 protected
	// headers unwrapped when ProtectedHeaders is true).
	Message []byte

	// Entity is the raw decrypted MIME entity bytes.
	Entity []byte

	// Cipher is the content-encryption algorithm used by the envelope.
	Cipher cms.ContentCipher

	// Authenticated is true when the envelope was RFC 5083 AuthEnvelopedData
	// (AES-GCM).
	Authenticated bool

	// Recipient is the matched CMS RecipientInfo used to decrypt the message.
	Recipient *cms.RecipientInfo

	// ProtectedHeaders is true if the decrypted entity carried RFC 9788
	// wrapped headers (message/rfc822; forwarded="no").
	ProtectedHeaders bool
}

// Decrypt decrypts an S/MIME application/pkcs7-mime (EnvelopedData or
// AuthEnvelopedData) message using lookup to locate the decryption key.
func Decrypt(msg []byte, lookup RecipientLookup) (*DecryptedMessage, error) {
	if lookup == nil {
		return nil, fmt.Errorf("%w: nil recipient lookup", ErrNoRecipient)
	}
	parsed, err := parseRawMessage(msg)
	if err != nil {
		return nil, err
	}
	ct := parsed.get("Content-Type")
	if ct == "" {
		return nil, fmt.Errorf("%w: missing Content-Type header", ErrNotSMIME)
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return nil, fmt.Errorf("%w: Content-Type: %w", ErrMalformed, err)
	}
	mt := strings.ToLower(mediaType)
	if mt != "application/pkcs7-mime" && mt != "application/x-pkcs7-mime" {
		return nil, fmt.Errorf("%w: Content-Type %q is not application/pkcs7-mime", ErrNotSMIME, mediaType)
	}

	der, err := decodeMIMEBody(parsed.body, parsed.get("Content-Transfer-Encoding"))
	if err != nil {
		return nil, err
	}
	oid, err := cms.ParseContentType(der)
	if err != nil {
		return nil, fmt.Errorf("%w: CMS ContentInfo: %w", ErrMalformed, err)
	}
	if !oid.Equal(cms.OIDEnvelopedData) && !oid.Equal(cms.OIDAuthEnvelopedData) {
		return nil, fmt.Errorf("%w: pkcs7-mime is not EnvelopedData or AuthEnvelopedData (OID %v)", ErrNotSMIME, oid)
	}

	env, err := cms.ParseEnveloped(der)
	if err != nil {
		return nil, fmt.Errorf("%w: parse EnvelopedData: %w", ErrMalformed, err)
	}

	recipient, key, err := lookup(env.Recipients)
	if err != nil {
		return nil, err
	}
	if recipient == nil || key == nil {
		return nil, ErrNoRecipient
	}

	entity, err := env.DecryptRecipient(recipient, key)
	if err != nil {
		return nil, err
	}

	unwrapped, protectedHeaders, err := unwrapProtectedHeaders(entity)
	if err != nil {
		return nil, err
	}
	var outMsg []byte
	if protectedHeaders {
		outMsg = unwrapped
	} else {
		outMsg, err = mergeOuterWithEntity(parsed.headers, entity)
		if err != nil {
			return nil, err
		}
	}

	return &DecryptedMessage{
		Message:          outMsg,
		Entity:           entity,
		Cipher:           env.Cipher,
		Authenticated:    env.Authenticated,
		Recipient:        recipient,
		ProtectedHeaders: protectedHeaders,
	}, nil
}

// DecryptAndVerify decrypts an S/MIME encrypted message and, if the decrypted
// payload is itself S/MIME signed, verifies its signature as well. If the
// decrypted message is not signed, verified is nil and err is nil.
func DecryptAndVerify(msg []byte, lookup RecipientLookup, opts VerifyOptions) (decrypted *DecryptedMessage, verified *VerifiedMessage, err error) {
	decrypted, err = Decrypt(msg, lookup)
	if err != nil {
		return nil, nil, err
	}
	info, err := Inspect(decrypted.Message)
	if err != nil {
		return decrypted, nil, nil
	}
	if info.Kind == KindSignedDetached || info.Kind == KindSignedOpaque {
		verified, err = Verify(decrypted.Message, opts)
		if err != nil {
			return decrypted, nil, err
		}
	}
	return decrypted, verified, nil
}
