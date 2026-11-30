package githubauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// minRSAKeyBits is the size of the keys GitHub generates for an App, the
// only keys it accepts: a shorter key is not an App key.
const minRSAKeyBits = 2048

// Signer signs with a GitHub App private key that its holder may not be
// able to read, such as one held in a vault. GitHub accepts only RS256 for
// an App JWT, so that is the one operation: RSASSA-PKCS1-v1_5 over a
// SHA-256 digest.
type Signer interface {
	// SignRS256 returns the signature of digest, the SHA-256 hash of the
	// message.
	SignRS256(ctx context.Context, digest []byte) ([]byte, error)
}

// ErrDigestSize marks a digest that is not a SHA-256 hash.
var ErrDigestSize = errors.New("the digest is not a SHA-256 hash")

// PEMSigner is a Signer whose RSA private key is in this process.
type PEMSigner struct {
	key *rsa.PrivateKey
}

// NewPEMSigner returns a Signer for the private key GitHub generated for
// the App: one PEM block, PKCS #1 as GitHub writes it or PKCS #8, RSA of
// 2048 bits or more. It refuses anything else with ErrInvalidKey, and no
// error it returns holds key material.
func NewPEMSigner(data []byte) (*PEMSigner, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%w: no PEM block", ErrInvalidKey)
	}
	// A second key in the file would leave which one signs to a guess.
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: data after the first PEM block", ErrInvalidKey)
	}
	// Legacy PEM encryption announces itself in headers (Proc-Type,
	// DEK-Info); GitHub never encrypts the key it hands out.
	if len(block.Headers) != 0 {
		return nil, fmt.Errorf("%w: the PEM block has headers, as an encrypted key does", ErrInvalidKey)
	}

	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parsing the PKCS #1 key: %w", ErrInvalidKey, err)
		}
		key = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parsing the PKCS #8 key: %w", ErrInvalidKey, err)
		}
		rsaKey, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: the key is %T, not RSA", ErrInvalidKey, k)
		}
		key = rsaKey
	default:
		return nil, fmt.Errorf("%w: the PEM block is %q, not \"RSA PRIVATE KEY\" or \"PRIVATE KEY\"", ErrInvalidKey, block.Type)
	}

	if bits := key.N.BitLen(); bits < minRSAKeyBits {
		return nil, fmt.Errorf("%w: the key has %d bits, fewer than %d", ErrInvalidKey, bits, minRSAKeyBits)
	}
	return &PEMSigner{key: key}, nil
}

// SignRS256 implements Signer.
func (s *PEMSigner) SignRS256(_ context.Context, digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ErrDigestSize, len(digest), sha256.Size)
	}
	// PKCS #1 v1.5 is deterministic; crypto/rand only blinds the private
	// key operation against timing attacks.
	return rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, digest)
}
