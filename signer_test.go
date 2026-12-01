package githubauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"
)

func pemBlock(t *testing.T, blockType string, der []byte, headers map[string]string) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der, Headers: headers})
}

func TestNewPEMSigner_Accepted(t *testing.T) {
	keyPEM := testKeyPEM(t)
	key := testSigner(t).key
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshalling PKCS #8: %v", err)
	}

	tests := []struct {
		name string
		data []byte
	}{
		{name: "PKCS #1, as GitHub writes it", data: keyPEM},
		{name: "PKCS #8", data: pemBlock(t, "PRIVATE KEY", pkcs8, nil)},
		{name: "surrounding blank lines", data: append(append([]byte("\n\n"), keyPEM...), "\n\n\t "...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewPEMSigner(tt.data)
			if err != nil {
				t.Fatalf("NewPEMSigner: %v", err)
			}
			digest := sha256.Sum256([]byte("message"))
			sig, err := s.SignRS256(context.Background(), digest[:])
			if err != nil {
				t.Fatalf("SignRS256: %v", err)
			}
			if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
				t.Fatalf("signature does not verify against the test key: %v", err)
			}
		})
	}
}

func TestNewPEMSigner_Refused(t *testing.T) {
	keyPEM := testKeyPEM(t)
	block, _ := pem.Decode(keyPEM)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating an EC key: %v", err)
	}
	ecPKCS8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshalling the EC key: %v", err)
	}
	ecSEC1, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshalling the EC key: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating an Ed25519 key: %v", err)
	}
	edPKCS8, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatalf("marshalling the Ed25519 key: %v", err)
	}
	smallKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generating a 1024-bit key: %v", err)
	}

	// Flip bytes inside the DER, so the PEM decodes but the key does not.
	corrupt := bytes.Clone(block.Bytes)
	for i := 20; i < 60; i++ {
		corrupt[i] ^= 0xff
	}

	tests := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "not PEM", data: []byte("not a key")},
		{name: "PEM without its END line", data: keyPEM[:len(keyPEM)/2]},
		{name: "corrupt PKCS #1", data: pemBlock(t, "RSA PRIVATE KEY", corrupt, nil)},
		{name: "corrupt PKCS #8", data: pemBlock(t, "PRIVATE KEY", corrupt, nil)},
		{name: "PKCS #8 EC key", data: pemBlock(t, "PRIVATE KEY", ecPKCS8, nil)},
		{name: "PKCS #8 Ed25519 key", data: pemBlock(t, "PRIVATE KEY", edPKCS8, nil)},
		{name: "SEC 1 EC key", data: pemBlock(t, "EC PRIVATE KEY", ecSEC1, nil)},
		{name: "certificate block", data: pemBlock(t, "CERTIFICATE", block.Bytes, nil)},
		{name: "encrypted PEM", data: pemBlock(t, "RSA PRIVATE KEY", block.Bytes,
			map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00000000000000000000000000000000"})},
		{name: "two keys", data: append(bytes.Clone(keyPEM), keyPEM...)},
		{name: "1024-bit key", data: pemBlock(t, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(smallKey), nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewPEMSigner(tt.data)
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("NewPEMSigner error = %v, want ErrInvalidKey", err)
			}
			if s != nil {
				t.Fatal("NewPEMSigner returned a signer with its error")
			}
			assertNoSecret(t, err, tt.data)
			assertNoSecret(t, err, keyPEM)
		})
	}
}

func TestPEMSigner_SignRS256_RefusesADigestOfTheWrongSize(t *testing.T) {
	s := testSigner(t)
	for _, size := range []int{0, 20, 31, 33, 64} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			sig, err := s.SignRS256(context.Background(), make([]byte, size))
			if !errors.Is(err, ErrDigestSize) {
				t.Fatalf("SignRS256(%d bytes) error = %v, want ErrDigestSize", size, err)
			}
			if sig != nil {
				t.Fatal("SignRS256 returned a signature with its error")
			}
		})
	}
}
