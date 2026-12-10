package smime

import (
	"crypto/x509"
	"fmt"
	"mime"
	"strings"
	"time"

	"github.com/smartcard-go/cms"
)

// Kind identifies the S/MIME structure of a message.
type Kind string

const (
	KindPlain          Kind = "plain"
	KindSignedDetached Kind = "signed-detached"
	KindSignedOpaque   Kind = "signed-opaque"
	KindEnveloped      Kind = "enveloped"
	KindAuthEnveloped  Kind = "auth-enveloped"
)

// MessageInfo summarizes the headers and S/MIME metadata of a message without
// decrypting it or requiring trust anchors.
type MessageInfo struct {
	Kind         Kind
	From         string
	To           string
	Cc           string
	Subject      string
	Date         string
	MessageID    string
	ContentType  string
	SMIMEType    string
	MICAlg       string
	Cipher       cms.ContentCipher
	HasCipher    bool
	SigningTime  time.Time
	Certificates []*x509.Certificate
	Recipients   []*cms.RecipientInfo
}

// Inspect inspects an RFC 5322 message and reports its S/MIME kind, headers,
// embedded certificates (for signed messages), and recipients/cipher (for
// encrypted messages).
func Inspect(msg []byte) (*MessageInfo, error) {
	parsed, err := parseRawMessageExact(msg)
	if err != nil {
		return nil, err
	}
	info := &MessageInfo{
		Kind:      KindPlain,
		From:      parsed.get("From"),
		To:        parsed.get("To"),
		Cc:        parsed.get("Cc"),
		Subject:   parsed.get("Subject"),
		Date:      parsed.get("Date"),
		MessageID: parsed.get("Message-ID"),
	}
	ct := parsed.get("Content-Type")
	if ct == "" {
		return info, nil
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return nil, fmt.Errorf("%w: Content-Type: %w", ErrMalformed, err)
	}
	info.ContentType = strings.ToLower(mediaType)
	info.SMIMEType = strings.ToLower(params["smime-type"])
	info.MICAlg = strings.ToLower(params["micalg"])

	switch info.ContentType {
	case "multipart/signed":
		protocol := strings.ToLower(params["protocol"])
		if protocol != "application/pkcs7-signature" && protocol != "application/x-pkcs7-signature" {
			return info, nil
		}
		boundary := params["boundary"]
		if boundary == "" {
			return nil, fmt.Errorf("%w: multipart/signed missing boundary", ErrMalformed)
		}
		_, sigDER, err := parseMultipartSigned(parsed.body, boundary)
		if err != nil {
			return nil, err
		}
		sd, err := cms.Parse(sigDER)
		if err != nil {
			return nil, fmt.Errorf("%w: SignedData: %w", ErrMalformed, err)
		}
		info.Kind = KindSignedDetached
		info.Certificates = sd.Certificates
		if len(sd.Signers) > 0 {
			if attr, ok := sd.Signers[0].Attribute(cms.OIDSigningTime); ok {
				var t time.Time
				if err := attr.Unmarshal(&t); err == nil {
					info.SigningTime = t
				}
			}
		}
		return info, nil

	case "application/pkcs7-mime", "application/x-pkcs7-mime":
		der, err := decodeMIMEBody(parsed.body, parsed.get("Content-Transfer-Encoding"))
		if err != nil {
			return nil, err
		}
		oid, err := cms.ParseContentType(der)
		if err != nil {
			return nil, fmt.Errorf("%w: CMS ContentInfo: %w", ErrMalformed, err)
		}
		switch {
		case oid.Equal(cms.OIDSignedData):
			sd, err := cms.Parse(der)
			if err != nil {
				return nil, fmt.Errorf("%w: SignedData: %w", ErrMalformed, err)
			}
			info.Kind = KindSignedOpaque
			info.Certificates = sd.Certificates
			if len(sd.Signers) > 0 {
				if attr, ok := sd.Signers[0].Attribute(cms.OIDSigningTime); ok {
					var t time.Time
					if err := attr.Unmarshal(&t); err == nil {
						info.SigningTime = t
					}
				}
			}
		case oid.Equal(cms.OIDEnvelopedData), oid.Equal(cms.OIDAuthEnvelopedData):
			env, err := cms.ParseEnveloped(der)
			if err != nil {
				return nil, fmt.Errorf("%w: EnvelopedData: %w", ErrMalformed, err)
			}
			if env.Authenticated {
				info.Kind = KindAuthEnveloped
			} else {
				info.Kind = KindEnveloped
			}
			info.Cipher = env.Cipher
			info.HasCipher = true
			info.Recipients = env.Recipients
		}
		return info, nil
	}

	return info, nil
}
