package piv

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

var (
	ErrPublicKeyNotFound     = errors.New("piv: public key not found")
	ErrPublicKeyConflict     = errors.New("piv: conflicting public key evidence")
	ErrMalformedPublicObject = errors.New("piv: malformed public object")
)

const (
	managedPublicKeyObjectMarker   = "piv-go:public-key:1"
	recoveredPublicKeyObjectMarker = "piv-go:public-key:cert:1"
)

type publicKeyEncoding interface {
	Bytes() []byte
}

// PublicKeyAlgorithm returns the supported PIV algorithm for public material.
func PublicKeyAlgorithm(key crypto.PublicKey) (byte, error) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k != nil && k.N != nil && k.N.Sign() > 0 && k.E >= 3 && k.E%2 == 1 {
			for _, algorithm := range []byte{AlgRSA1024, AlgRSA2048, AlgRSA3072, AlgRSA4096} {
				length, _ := rsaModulusLength(algorithm)
				if k.Size() == length {
					return algorithm, nil
				}
			}
		}
	case *ecdsa.PublicKey:
		if k != nil && k.Curve != nil && k.X != nil && k.Y != nil && k.Curve.IsOnCurve(k.X, k.Y) {
			switch k.Curve {
			case elliptic.P256():
				return AlgECCP256, nil
			case elliptic.P384():
				return AlgECCP384, nil
			}
		}
	case ed25519.PublicKey:
		if len(k) == ed25519.PublicKeySize {
			return AlgEd25519, nil
		}
	case *ecdh.PublicKey:
		if k != nil && k.Curve() == ecdh.X25519() {
			return AlgX25519, nil
		}
	case *OpaquePublicKey:
		if k != nil {
			if size, ok := yubiKey6PublicKeyLength(k.Algorithm); ok && len(k.Raw) == size {
				return k.Algorithm, nil
			}
		}
	case OpaquePublicKey:
		return PublicKeyAlgorithm(&k)
	}
	if algorithm, native, _ := nativeMLDSAPublicKey(key); native != nil {
		return algorithm, nil
	}
	return 0, fmt.Errorf("piv: invalid or unsupported public key %T (algorithm context required)", key)
}

// EncodePublicKeyObject encodes a version-marked standalone public object for
// a qualified vendor storage location. Tag 0x80 preserves algorithm context
// for otherwise indistinguishable Ed25519 and X25519 templates.
func EncodePublicKeyObject(algorithm byte, publicKey crypto.PublicKey) ([]byte, error) {
	return encodeStandalonePublicKeyObject(algorithm, publicKey, managedPublicKeyObjectMarker)
}

// EncodeRecoveredPublicKeyObject stores a certificate-derived key with
// replaceable provenance in the library's standalone namespace.
func EncodeRecoveredPublicKeyObject(algorithm byte, publicKey crypto.PublicKey) ([]byte, error) {
	return encodeStandalonePublicKeyObject(algorithm, publicKey, recoveredPublicKeyObjectMarker)
}

// EncodeRecoveredPublicKeyTemplateObject stores a certificate-derived key in
// a vendor mirror or a legacy shared slot without adding a certificate field.
func EncodeRecoveredPublicKeyTemplateObject(algorithm byte, publicKey crypto.PublicKey) ([]byte, error) {
	template, err := encodeManagedPublicKeyTemplate(algorithm, publicKey)
	if err != nil {
		return nil, err
	}
	data := append(template, iso7816.EncodeTLV(0x71, []byte{0})...)
	data = append(data, iso7816.EncodeTLV(0xFE, nil)...)
	marker := append([]byte(recoveredPublicKeyObjectMarker), algorithm)
	data = append(data, iso7816.EncodeTLV(0x82, marker)...)
	return iso7816.EncodeTLV(0x53, data), nil
}

func encodeStandalonePublicKeyObject(algorithm byte, publicKey crypto.PublicKey, marker string) ([]byte, error) {
	template, err := encodeManagedPublicKeyTemplate(algorithm, publicKey)
	if err != nil {
		return nil, err
	}
	data := iso7816.EncodeTLV(0x80, []byte{algorithm})
	data = append(data, iso7816.EncodeTLV(0x81, []byte(marker))...)
	return iso7816.EncodeTLV(0x53, append(data, template...)), nil
}

func encodeManagedPublicKeyTemplate(algorithm byte, publicKey crypto.PublicKey) ([]byte, error) {
	actual, err := PublicKeyAlgorithm(publicKey)
	if err != nil {
		return nil, err
	}
	if actual != algorithm {
		return nil, fmt.Errorf("piv: public key algorithm %02X does not match %02X", actual, algorithm)
	}
	switch k := publicKey.(type) {
	case ed25519.PublicKey:
		publicKey = &OpaquePublicKey{Algorithm: algorithm, Raw: k}
	case *ecdh.PublicKey:
		publicKey = &OpaquePublicKey{Algorithm: algorithm, Raw: k.Bytes()}
	default:
		if _, key, _ := nativeMLDSAPublicKey(publicKey); key != nil {
			publicKey = &OpaquePublicKey{Algorithm: algorithm, Raw: key.Bytes()}
		}
	}
	return encodeGeneratedPublicKeyTemplate(algorithm, publicKey)
}

// CertificatePublicKey returns certificate public material. ML-DSA public keys
// use the PIV OpaquePublicKey representation on every supported Go version.
func CertificatePublicKey(der []byte) (crypto.PublicKey, error) {
	_, key, err := ParseCertificateWithPublicKey(der)
	return key, err
}

// ParseCertificateWithPublicKey parses a DER certificate and returns its PIV
// public key without verifying the issuer's signature. The parsed certificate
// is nil if only the legacy ML-DSA parser could read the input.
func ParseCertificateWithPublicKey(der []byte) (*x509.Certificate, crypto.PublicKey, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		if pq, pqErr := ParseMLDSACertificateDER(der); pqErr == nil {
			return nil, &OpaquePublicKey{Algorithm: pq.Algorithm, Raw: pq.PublicKey}, nil
		}
		return nil, nil, err
	}
	if _, _, nativeMLDSA := nativeMLDSAPublicKey(cert.PublicKey); cert.PublicKey != nil && !nativeMLDSA {
		return cert, cert.PublicKey, nil
	}

	// Older versions of crypto/x509 leave the ML-DSA public key unset.
	// Use the SPKI on all versions to check the original BIT STRING and
	// extract the subject key independently of the issuer's algorithm.
	var spki mldsaSubjectPublicKeyInfo
	rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	if err != nil {
		return nil, nil, fmt.Errorf("piv: parse certificate subject public key: %w", err)
	}
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("piv: trailing data after certificate subject public key")
	}
	algorithm, raw, err := spki.publicKey()
	if err != nil {
		return nil, nil, err
	}
	return cert, &OpaquePublicKey{Algorithm: algorithm, Raw: raw}, nil
}

// PublicKeysEqual compares mathematical public material, including legacy
// opaque templates whose algorithm context is missing.
func PublicKeysEqual(a, b crypto.PublicKey) bool {
	raw := func(key crypto.PublicKey) (byte, []byte, bool) {
		switch k := key.(type) {
		case *OpaquePublicKey:
			if k != nil {
				return k.Algorithm, k.Raw, true
			}
		case OpaquePublicKey:
			return k.Algorithm, k.Raw, true
		case ed25519.PublicKey:
			return AlgEd25519, k, true
		case *ecdh.PublicKey:
			if k != nil && k.Curve() == ecdh.X25519() {
				return AlgX25519, k.Bytes(), true
			}
		}
		if algorithm, native, ok := nativeMLDSAPublicKey(key); ok {
			if native == nil {
				return 0, nil, true
			}
			return algorithm, native.Bytes(), true
		}
		return 0, nil, false
	}
	aa, ar, ao := raw(a)
	ba, br, bo := raw(b)
	if ao || bo {
		return ao && bo && len(ar) > 0 && (aa == 0 || ba == 0 || aa == ba) && bytes.Equal(ar, br)
	}
	if a == nil || b == nil {
		return false
	}
	switch key := a.(type) {
	case *rsa.PublicKey:
		other, ok := b.(*rsa.PublicKey)
		return ok && key != nil && other != nil && key.N != nil && other.N != nil && key.E == other.E && key.N.Cmp(other.N) == 0
	case *ecdsa.PublicKey:
		other, ok := b.(*ecdsa.PublicKey)
		return ok && key != nil && other != nil && key.Curve != nil && key.Curve == other.Curve && key.X != nil && key.Y != nil && other.X != nil && other.Y != nil && key.X.Cmp(other.X) == 0 && key.Y.Cmp(other.Y) == 0
	}
	ad, ae := x509.MarshalPKIXPublicKey(a)
	bd, be := x509.MarshalPKIXPublicKey(b)
	return ae == nil && be == nil && bytes.Equal(ad, bd)
}
