package smime_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/smime"
)

type testIdentity struct {
	cert *x509.Certificate
	key  any
}

func makeTestPKI(t *testing.T) (ca *testIdentity, roots *x509.CertPool, issue func(cn, email string, key any) *testIdentity) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test S/MIME Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots = x509.NewCertPool()
	roots.AddCert(caCert)

	var serialCounter int64 = 100
	issue = func(cn, email string, key any) *testIdentity {
		t.Helper()
		serialCounter++
		var pub any
		switch k := key.(type) {
		case *rsa.PrivateKey:
			pub = &k.PublicKey
		case *ecdsa.PrivateKey:
			pub = &k.PublicKey
		default:
			t.Fatalf("unsupported key type %T", key)
		}
		tmpl := &x509.Certificate{
			SerialNumber:   big.NewInt(serialCounter),
			Subject:        pkix.Name{CommonName: cn},
			EmailAddresses: []string{email},
			NotBefore:      time.Now().Add(-time.Hour),
			NotAfter:       time.Now().Add(24 * time.Hour),
			KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageKeyAgreement,
			ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
			SubjectKeyId:   []byte{byte(serialCounter), 0xAB, 0xCD, 0xEF},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return &testIdentity{cert: cert, key: key}
	}
	return &testIdentity{cert: caCert, key: caKey}, roots, issue
}

func TestSignAndVerify(t *testing.T) {
	_, roots, issue := makeTestPKI(t)
	aliceKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	alice := issue("Alice", "alice@example.com", aliceKey)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	bob := issue("Bob", "bob@example.com", rsaKey)

	// Input deliberately uses bare LF to exercise RFC 8551 CRLF canonicalization.
	plainMsg := []byte("From: Alice <alice@example.com>\nTo: bob@example.com\nSubject: Quarterly report\nContent-Type: text/plain; charset=utf-8\n\nHello Bob,\nSee attached.\n")

	for _, tc := range []struct {
		name string
		opts smime.SignOptions
		kind smime.Kind
	}{
		{"Detached SHA-256", smime.SignOptions{Hash: crypto.SHA256}, smime.KindSignedDetached},
		{"Detached SHA-384", smime.SignOptions{Hash: crypto.SHA384}, smime.KindSignedDetached},
		{"Opaque SHA-256", smime.SignOptions{Hash: crypto.SHA256, Opaque: true}, smime.KindSignedOpaque},
		{"Detached ProtectHeaders", smime.SignOptions{Hash: crypto.SHA256, ProtectHeaders: true}, smime.KindSignedDetached},
		{"Opaque ProtectHeaders", smime.SignOptions{Hash: crypto.SHA256, Opaque: true, ProtectHeaders: true}, smime.KindSignedOpaque},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := smime.Sign(plainMsg, alice.cert, aliceKey, tc.opts)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}

			info, err := smime.Inspect(signed)
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if info.Kind != tc.kind {
				t.Fatalf("Inspect.Kind = %q, want %q", info.Kind, tc.kind)
			}
			if len(info.Certificates) == 0 {
				t.Fatalf("expected embedded signer certificate")
			}

			vm, err := smime.Verify(signed, smime.VerifyOptions{Roots: roots})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if len(vm.Signers) != 1 || vm.Signers[0].Subject.CommonName != "Alice" {
				t.Fatalf("unexpected signers: %+v", vm.Signers)
			}
			if vm.ProtectedHeaders != tc.opts.ProtectHeaders {
				t.Fatalf("ProtectedHeaders = %v, want %v", vm.ProtectedHeaders, tc.opts.ProtectHeaders)
			}
			if !strings.Contains(string(vm.Message), "Hello Bob,") {
				t.Fatalf("verified message missing body: %q", vm.Message)
			}
			if vm.SigningTime.IsZero() {
				t.Fatalf("expected non-zero SigningTime")
			}

			// Tampering with body must fail verification.
			tampered := bytes.Replace(signed, []byte("Hello Bob"), []byte("Hello Eve"), 1)
			if !bytes.Equal(tampered, signed) {
				if _, err := smime.Verify(tampered, smime.VerifyOptions{Roots: roots}); !errors.Is(err, smime.ErrVerification) {
					t.Fatalf("tampered Verify = %v, want ErrVerification", err)
				}
			}

			// Untrusted root pool must fail unless SkipTrustVerify is set.
			emptyRoots := x509.NewCertPool()
			if _, err := smime.Verify(signed, smime.VerifyOptions{Roots: emptyRoots}); !errors.Is(err, smime.ErrVerification) {
				t.Fatalf("untrusted Verify = %v, want ErrVerification", err)
			}
			if _, err := smime.Verify(signed, smime.VerifyOptions{SkipTrustVerify: true}); err != nil {
				t.Fatalf("SkipTrustVerify failed: %v", err)
			}
		})
	}

	// Sender mismatch (From: alice@example.com signed by Bob's cert) must fail with ErrSenderMismatch.
	t.Run("SenderMismatch", func(t *testing.T) {
		signedByBob, err := smime.Sign(plainMsg, bob.cert, rsaKey, smime.SignOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := smime.Verify(signedByBob, smime.VerifyOptions{Roots: roots}); !errors.Is(err, smime.ErrSenderMismatch) {
			t.Fatalf("Verify(wrong sender) = %v, want ErrSenderMismatch", err)
		}
		if _, err := smime.Verify(signedByBob, smime.VerifyOptions{Roots: roots, SkipSenderCheck: true}); err != nil {
			t.Fatalf("Verify(SkipSenderCheck) = %v", err)
		}
	})

	// RFC 9788 header protection: spoofing outer From on a protected-header signed message must fail.
	t.Run("ProtectedHeaderOuterFromSpoof", func(t *testing.T) {
		signed, err := smime.Sign(plainMsg, alice.cert, aliceKey, smime.SignOptions{ProtectHeaders: true})
		if err != nil {
			t.Fatal(err)
		}
		spoofed := bytes.Replace(signed, []byte("From: Alice <alice@example.com>"), []byte("From: Mallory <mallory@example.com>"), 1)
		if _, err := smime.Verify(spoofed, smime.VerifyOptions{Roots: roots}); !errors.Is(err, smime.ErrSenderMismatch) {
			t.Fatalf("Verify(spoofed outer From) = %v, want ErrSenderMismatch", err)
		}
	})
}

func TestEncryptDecryptAndSignAndEncrypt(t *testing.T) {
	_, roots, issue := makeTestPKI(t)
	aliceKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	alice := issue("Alice", "alice@example.com", aliceKey)
	bobRSAKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	bobRSA := issue("Bob RSA", "bob@example.com", bobRSAKey)
	carolECKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	carolEC := issue("Carol P384", "carol@example.com", carolECKey)
	eveKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	eve := issue("Eve", "eve@example.com", eveKey)

	msg := []byte("From: alice@example.com\r\nTo: bob@example.com, carol@example.com\r\nSubject: Top Secret Plan\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nMeet at dawn.\r\n")

	for _, tc := range []struct {
		name           string
		cipher         cms.ContentCipher
		protectHeaders bool
	}{
		{"AES256CBC", cms.AES256CBC, false},
		{"AES128CBC", cms.AES128CBC, false},
		{"AES256GCM", cms.AES256GCM, false},
		{"AES256GCM+ProtectHeaders", cms.AES256GCM, true},
	} {
		t.Run("Encrypt/"+tc.name, func(t *testing.T) {
			enc, err := smime.Encrypt(msg, []*x509.Certificate{bobRSA.cert, carolEC.cert}, smime.EncryptOptions{
				Cipher:         tc.cipher,
				ProtectHeaders: tc.protectHeaders,
			})
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}

			info, err := smime.Inspect(enc)
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if tc.protectHeaders {
				if info.Subject != "..." {
					t.Fatalf("outer Subject = %q, want \"...\"", info.Subject)
				}
				if strings.Contains(string(enc), "Top Secret Plan") {
					t.Fatalf("protected Subject leaked in outer ciphertext")
				}
			}
			if len(info.Recipients) != 2 {
				t.Fatalf("len(Recipients) = %d, want 2", len(info.Recipients))
			}

			// Bob (RSA) and Carol (P-384 ECDH) both decrypt cleanly.
			for _, rec := range []struct {
				name string
				id   *testIdentity
			}{
				{"Bob-RSA", bobRSA},
				{"Carol-P384", carolEC},
			} {
				dec, err := smime.Decrypt(enc, smime.StaticRecipient(rec.id.cert, rec.id.key))
				if err != nil {
					t.Fatalf("Decrypt(%s): %v", rec.name, err)
				}
				if dec.ProtectedHeaders != tc.protectHeaders {
					t.Fatalf("ProtectedHeaders = %v, want %v", dec.ProtectedHeaders, tc.protectHeaders)
				}
				if !strings.Contains(string(dec.Message), "Subject: Top Secret Plan") {
					t.Fatalf("decrypted message missing real Subject: %q", dec.Message)
				}
				if !strings.Contains(string(dec.Message), "Meet at dawn.") {
					t.Fatalf("decrypted message missing body: %q", dec.Message)
				}
			}

			// Eve has no matching recipient.
			if _, err := smime.Decrypt(enc, smime.StaticRecipient(eve.cert, eve.key)); !errors.Is(err, smime.ErrNoRecipient) {
				t.Fatalf("Decrypt(Eve) = %v, want ErrNoRecipient", err)
			}
		})
	}

	t.Run("SignAndEncrypt+DecryptAndVerify", func(t *testing.T) {
		protected, err := smime.SignAndEncrypt(
			msg,
			alice.cert,
			aliceKey,
			[]*x509.Certificate{bobRSA.cert, carolEC.cert},
			smime.SignAndEncryptOptions{
				Sign:    smime.SignOptions{Hash: crypto.SHA256},
				Encrypt: smime.EncryptOptions{Cipher: cms.AES256GCM, ProtectHeaders: true},
			},
		)
		if err != nil {
			t.Fatalf("SignAndEncrypt: %v", err)
		}
		if strings.Contains(string(protected), "Top Secret Plan") {
			t.Fatalf("real Subject leaked into outer headers")
		}

		dec, ver, err := smime.DecryptAndVerify(
			protected,
			smime.StaticRecipient(carolEC.cert, carolEC.key),
			smime.VerifyOptions{Roots: roots},
		)
		if err != nil {
			t.Fatalf("DecryptAndVerify: %v", err)
		}
		if dec == nil || ver == nil {
			t.Fatalf("expected both decrypted and verified results")
		}
		if !ver.ProtectedHeaders {
			t.Fatalf("expected ver.ProtectedHeaders = true")
		}
		if !strings.Contains(string(ver.Message), "Subject: Top Secret Plan") {
			t.Fatalf("verified message missing real Subject: %q", ver.Message)
		}
		if !strings.Contains(string(ver.Message), "Meet at dawn.") {
			t.Fatalf("verified message missing body: %q", ver.Message)
		}
	})
}

func TestOpenSSL3SMIMEInterop(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	ca, roots, issue := makeTestPKI(t)

	writePEM := func(name, blockType string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writeIdentity := func(prefix string, id *testIdentity) (certPath, keyPath string) {
		certPath = writePEM(prefix+".crt", "CERTIFICATE", id.cert.Raw)
		keyDER, err := x509.MarshalPKCS8PrivateKey(id.key)
		if err != nil {
			t.Fatal(err)
		}
		keyPath = writePEM(prefix+".key", "PRIVATE KEY", keyDER)
		return certPath, keyPath
	}

	caPath := writePEM("ca.crt", "CERTIFICATE", ca.cert.Raw)
	aliceKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	alice := issue("Alice", "alice@example.com", aliceKey)
	bobKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	bob := issue("Bob", "bob@example.com", bobKey)

	aliceCertPath, aliceKeyPath := writeIdentity("alice", alice)
	bobCertPath, bobKeyPath := writeIdentity("bob", bob)

	plainMsg := []byte("From: alice@example.com\r\nTo: bob@example.com\r\nSubject: OpenSSL Interop\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello from smartcard-go/smime!\r\n")
	plainPath := filepath.Join(dir, "plain.eml")
	if err := os.WriteFile(plainPath, plainMsg, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Go Sign (detached) -> OpenSSL verify (with CA verification!).
	t.Run("Go->OSSL Detached Sign", func(t *testing.T) {
		signed, err := smime.Sign(plainMsg, alice.cert, aliceKey, smime.SignOptions{})
		if err != nil {
			t.Fatal(err)
		}
		signedPath := filepath.Join(dir, "go-signed.eml")
		if err := os.WriteFile(signedPath, signed, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("openssl", "cms", "-verify", "-inform", "SMIME", "-in", signedPath, "-CAfile", caPath, "-out", os.DevNull)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl cms -verify failed: %v\n%s", err, out)
		}
	})

	// 2. OpenSSL Sign (detached S/MIME) -> Go Verify.
	t.Run("OSSL->Go Detached Sign", func(t *testing.T) {
		cmd := exec.Command("openssl", "cms", "-sign", "-signer", aliceCertPath, "-inkey", aliceKeyPath, "-in", plainPath, "-from", "alice@example.com", "-to", "bob@example.com", "-subject", "OpenSSL Signed")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("openssl cms -sign failed: %v\n%s", err, out)
		}
		vm, err := smime.Verify(out, smime.VerifyOptions{Roots: roots})
		if err != nil {
			t.Fatalf("smime.Verify(OpenSSL signed): %v", err)
		}
		if !strings.Contains(string(vm.Message), "Hello from smartcard-go/smime!") {
			t.Fatalf("unexpected verified body: %q", vm.Message)
		}
	})

	// 3. Go Encrypt (RSA-OAEP & P-256 ECDH, CBC & GCM) -> OpenSSL Decrypt.
	for _, tc := range []struct {
		name     string
		cert     *x509.Certificate
		certPath string
		keyPath  string
		cipher   cms.ContentCipher
	}{
		{"Go->OSSL RSA AES256CBC", bob.cert, bobCertPath, bobKeyPath, cms.AES256CBC},
		{"Go->OSSL RSA AES256GCM", bob.cert, bobCertPath, bobKeyPath, cms.AES256GCM},
		{"Go->OSSL P256 AES256CBC", alice.cert, aliceCertPath, aliceKeyPath, cms.AES256CBC},
		{"Go->OSSL P256 AES256GCM", alice.cert, aliceCertPath, aliceKeyPath, cms.AES256GCM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := smime.Encrypt(plainMsg, []*x509.Certificate{tc.cert}, smime.EncryptOptions{Cipher: tc.cipher})
			if err != nil {
				t.Fatal(err)
			}
			encPath := filepath.Join(dir, "go-enc.eml")
			if err := os.WriteFile(encPath, enc, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("openssl", "cms", "-decrypt", "-inform", "SMIME", "-in", encPath, "-recip", tc.certPath, "-inkey", tc.keyPath)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("openssl cms -decrypt failed: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), "Hello from smartcard-go/smime!") {
				t.Fatalf("unexpected decrypted output: %q", out)
			}
		})
	}

	// 4. OpenSSL Encrypt -> Go Decrypt (RSA & P-256).
	for _, tc := range []struct {
		name string
		id   *testIdentity
		args []string
	}{
		{
			"OSSL->Go RSA AES256GCM", bob,
			[]string{"cms", "-encrypt", "-aes-256-gcm", "-in", plainPath, "-from", "alice@example.com", "-to", "bob@example.com", "-subject", "Secret", "-recip", bobCertPath, "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256"},
		},
		{
			"OSSL->Go P256 AES256CBC", alice,
			[]string{"cms", "-encrypt", "-aes-256-cbc", "-in", plainPath, "-from", "bob@example.com", "-to", "alice@example.com", "-subject", "Secret", "-recip", aliceCertPath, "-keyopt", "ecdh_kdf_md:sha256"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("openssl", tc.args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("openssl cms -encrypt failed: %v\n%s", err, out)
			}
			dec, err := smime.Decrypt(out, smime.StaticRecipient(tc.id.cert, tc.id.key))
			if err != nil {
				t.Fatalf("smime.Decrypt: %v", err)
			}
			if !strings.Contains(string(dec.Message), "Hello from smartcard-go/smime!") {
				t.Fatalf("unexpected decrypted message: %q", dec.Message)
			}
		})
	}
}
