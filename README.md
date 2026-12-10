# smime

Pure-Go **S/MIME 4.0** ([RFC 8551](https://www.rfc-editor.org/rfc/rfc8551))
signing, verification, encryption, decryption, and inspection, with optional
[RFC 9788](https://www.rfc-editor.org/rfc/rfc9788) header protection.

Depends only on [`github.com/smartcard-go/cms`](https://github.com/smartcard-go/cms)
and the Go standard library. No cgo and no OpenSSL bindings.

```go
import "github.com/smartcard-go/smime"
```

## Features

- **Detached & opaque signing** (`multipart/signed` with `micalg=sha-256|sha-384|sha-512` and `application/pkcs7-mime`), including `signingTime`, `SigningCertificateV2` (RFC 5035), and `SMIMECapabilities` signed attributes.
- **Verification** with X.509 chain validation (`ExtKeyUsageEmailProtection`) and RFC 8551 §4.4.2 `From` header ↔ signer certificate email SAN binding.
- **Encryption & decryption** using AES-256-CBC / AES-128-CBC (`EnvelopedData`) and AES-256-GCM / AES-128-GCM (`AuthEnvelopedData`) for RSA (RSAES-OAEP SHA-256 default, or PKCS #1 v1.5) and ECDH P-256/P-384 recipients.
- **Hardware-token friendly**: accepts any `crypto.Signer`, `crypto.Decrypter`, or `cms.KeyAgreement` (such as PIV smart card keys via [`smartcard-go/piv`](https://github.com/smartcard-go/piv)) and resolves recipients through a `RecipientLookup` callback so multi-slot cards can match current and retired key-management slots.
- **RFC 9788 header protection**: opt-in `ProtectHeaders` wraps the complete RFC 5322 message in `message/rfc822; forwarded="no"` and replaces the outer `Subject` with `"..."` on encrypted envelopes.
- **OpenSSL 3 interoperability**: tested bidirectionally against `openssl cms -sign/-verify/-encrypt/-decrypt` in S/MIME format.

## Quick Example

```go
// Sign a message with any crypto.Signer (including a PIV slot 9C key).
signed, err := smime.Sign(rawEmail, signerCert, signerKey, smime.SignOptions{})

// Verify signature, X.509 chain, and From-header email binding.
verified, err := smime.Verify(signed, smime.VerifyOptions{Roots: rootPool})

// Sign-then-encrypt with AES-256-GCM and RFC 9788 protected headers.
sealed, err := smime.SignAndEncrypt(rawEmail, signerCert, signerKey, recipientCerts, smime.SignAndEncryptOptions{
	Encrypt: smime.EncryptOptions{
		Cipher:         cms.AES256GCM,
		ProtectHeaders: true,
	},
})

// Decrypt and verify (e.g. matching across PIV slot 9D and retired slots 82-95).
decrypted, verified, err := smime.DecryptAndVerify(sealed, recipientLookup, smime.VerifyOptions{Roots: rootPool})
```
