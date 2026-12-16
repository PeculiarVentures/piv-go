// Package cardcrypto implements the emulator's protocol-independent key operations.
package cardcrypto

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// Algorithm identifies a key type and its modulus size or curve.
type Algorithm string

const (
	RSA1024   Algorithm = "rsa1024"
	RSA2048   Algorithm = "rsa2048"
	RSA3072   Algorithm = "rsa3072"
	RSA4096   Algorithm = "rsa4096"
	ECDSAP256 Algorithm = "ecdsa-p256"
	ECDSAP384 Algorithm = "ecdsa-p384"
	ECDSAP521 Algorithm = "ecdsa-p521"
	Ed25519   Algorithm = "ed25519"
	X25519    Algorithm = "x25519"
)

// Key holds emulator private material. Its zero value has no key.
type Key struct {
	private crypto.PrivateKey
}

// Format keeps private key material out of formatted output.
func (Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "cardcrypto.Key(redacted)") }

// Generate creates a key using crypto/rand.
func Generate(algorithm Algorithm) (Key, error) {
	var private crypto.PrivateKey
	var err error
	bits, curve := algorithm.rsaBits(), algorithm.ecdsaCurve()
	switch {
	case bits != 0:
		var key *rsa.PrivateKey
		key, err = rsa.GenerateKey(rand.Reader, bits)
		if err == nil {
			// Finish initialization before the key can be marshaled concurrently.
			key.Precompute()
		}
		private = key
	case curve != nil:
		private, err = ecdsa.GenerateKey(curve, rand.Reader)
	case algorithm == Ed25519:
		_, private, err = ed25519.GenerateKey(rand.Reader)
	case algorithm == X25519:
		private, err = ecdh.X25519().GenerateKey(rand.Reader)
	default:
		return Key{}, fmt.Errorf("unsupported key algorithm %q", algorithm)
	}
	if err != nil {
		return Key{}, fmt.Errorf("generate %s key: %w", algorithm, err)
	}
	return Key{private: private}, nil
}

// ParsePKCS8 restores a key from the emulator's canonical PKCS #8 snapshot encoding.
func ParsePKCS8(algorithm Algorithm, der []byte) (Key, error) {
	return parsePKCS8(algorithm, der, false)
}

// ParseImportedPKCS8 restores an imported key. YubiKey RSA import selects
// the algorithm by modulus byte width, which permits leading zero bits.
func ParseImportedPKCS8(algorithm Algorithm, der []byte) (Key, error) {
	return parsePKCS8(algorithm, der, true)
}

func parsePKCS8(algorithm Algorithm, der []byte, imported bool) (Key, error) {
	private, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return Key{}, errors.New("invalid PKCS #8 key")
	}
	if !algorithm.matches(private, imported) {
		return Key{}, fmt.Errorf("PKCS #8 key does not match %q", algorithm)
	}
	key := Key{private: private}
	canonical, err := key.MarshalPKCS8()
	if err != nil {
		return Key{}, err
	}
	// The standard parser accepts ignored fields and data after the ASN.1 value.
	matches := bytes.Equal(canonical, der)
	clear(canonical)
	if !matches {
		return Key{}, errors.New("invalid PKCS #8 snapshot encoding")
	}
	return key, nil
}

// Public returns the public key with any mutable key material copied.
func (k Key) Public() crypto.PublicKey {
	switch private := k.private.(type) {
	case *rsa.PrivateKey:
		return &rsa.PublicKey{N: new(big.Int).Set(private.N), E: private.E}
	case *ecdsa.PrivateKey:
		return &ecdsa.PublicKey{
			Curve: private.Curve,
			X:     new(big.Int).Set(private.X),
			Y:     new(big.Int).Set(private.Y),
		}
	case ed25519.PrivateKey:
		return private.Public()
	case *ecdh.PrivateKey:
		return private.PublicKey()
	default:
		return nil
	}
}

// MarshalPKCS8 encodes the private key for emulator snapshots.
func (k Key) MarshalPKCS8() ([]byte, error) {
	if k.private == nil {
		return nil, errors.New("missing snapshot key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(k.private)
	if err != nil {
		return nil, errors.New("encode PKCS #8 snapshot key")
	}
	return der, nil
}

func (a Algorithm) matches(private crypto.PrivateKey, imported bool) bool {
	switch key := private.(type) {
	case *rsa.PrivateKey:
		if imported {
			bits := a.rsaBits()
			return bits/8 == key.Size() && key.E == rsaImportExponent && len(key.Primes) == 2 &&
				key.Primes[0].BitLen() <= bits/2 && key.Primes[1].BitLen() <= bits/2
		}
		return a.rsaBits() == key.N.BitLen()
	case *ecdsa.PrivateKey:
		return a.ecdsaCurve() == key.Curve
	case ed25519.PrivateKey:
		return a == Ed25519
	case *ecdh.PrivateKey:
		return a == X25519 && key.Curve() == ecdh.X25519()
	default:
		return false
	}
}

func (a Algorithm) rsaBits() int {
	switch a {
	case RSA1024:
		return 1024
	case RSA2048:
		return 2048
	case RSA3072:
		return 3072
	case RSA4096:
		return 4096
	default:
		return 0
	}
}

func (a Algorithm) ecdsaCurve() elliptic.Curve {
	switch a {
	case ECDSAP256:
		return elliptic.P256()
	case ECDSAP384:
		return elliptic.P384()
	case ECDSAP521:
		return elliptic.P521()
	default:
		return nil
	}
}
