// Package smime implements S/MIME 4.0 (RFC 8551) message signing, verification,
// encryption, decryption, and inspection, with optional RFC 9788 header
// protection, built exclusively on [github.com/smartcard-go/cms] and the Go
// standard library.
//
// No cgo and no OpenSSL bindings are required. Hardware signers and decryptors
// (such as PIV smart cards) plug in directly via [crypto.Signer],
// [crypto.Decrypter], and [cms.KeyAgreement].
//
// # Signing and Verification
//
// [Sign] produces a detached multipart/signed message (RFC 8551 §3.4.3.2) by
// default, or an opaque application/pkcs7-mime message when [SignOptions.Opaque]
// is set. Signatures automatically include signingTime, SigningCertificateV2
// (RFC 5035), and SMIMECapabilities (RFC 8551 §2.5.2) signed attributes.
//
// [Verify] verifies both detached and opaque S/MIME signatures, validates the
// signer's X.509 certificate chain (unless [VerifyOptions.SkipTrustVerify] is
// set), unwraps RFC 9788 protected headers if present, and enforces RFC 8551
// From-header-to-certificate email binding.
//
// # Encryption and Decryption
//
// [Encrypt] creates an application/pkcs7-mime message carrying either RFC 5652
// EnvelopedData (AES-256-CBC / AES-128-CBC) or RFC 5083 AuthEnvelopedData
// (AES-256-GCM / AES-128-GCM) for one or more RSA or ECDH (P-256/P-384)
// recipient certificates. [SignAndEncrypt] performs RFC 8551 §3.6
// sign-then-encrypt composition.
//
// [Decrypt] locates the matching recipient entry via a [RecipientLookup]
// callback (allowing multi-slot smart cards to match across current and retired
// key management slots), decrypts the message, and unwraps RFC 9788 protected
// headers if present.
package smime

import "errors"

var (
	// ErrNotSMIME is returned when a message does not carry an S/MIME Content-Type.
	ErrNotSMIME = errors.New("smime: not an S/MIME message")

	// ErrMalformed is returned when MIME headers, boundaries, base64 encoding,
	// or embedded CMS structures cannot be parsed.
	ErrMalformed = errors.New("smime: malformed message")

	// ErrVerification is returned when cryptographic signature or X.509 chain
	// verification fails.
	ErrVerification = errors.New("smime: verification failed")

	// ErrSenderMismatch is returned when the message's From address does not
	// match any email address in the signer's certificate (RFC 8551 §4.4.2),
	// or when protected and outer From headers disagree.
	ErrSenderMismatch = errors.New("smime: From header does not match signer certificate")

	// ErrNoRecipient is returned when no RecipientInfo in an encrypted message
	// matches any available decryption certificate or key.
	ErrNoRecipient = errors.New("smime: no matching recipient")
)
