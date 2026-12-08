package piv

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

var oidX25519 = asn1.ObjectIdentifier{1, 3, 101, 110}

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// ParsePKIXPublicKey parses DER SubjectPublicKeyInfo. X25519 returns an
// *ecdh.PublicKey. ML-DSA and ML-KEM use *OpaquePublicKey across Go versions.
func ParsePKIXPublicKey(der []byte) (crypto.PublicKey, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, fmt.Errorf("piv: parse SubjectPublicKeyInfo: %w", err)
	}
	// Unmarshal can ignore extra SEQUENCE members, and crypto/x509 can
	// right-align a BIT STRING. Require exactly the declared fields.
	encoded, err := asn1.Marshal(spki)
	if err != nil || len(rest) != 0 || !bytes.Equal(encoded, der) || spki.PublicKey.BitLength != 8*len(spki.PublicKey.Bytes) {
		return nil, fmt.Errorf("piv: malformed SubjectPublicKeyInfo")
	}
	if algorithm, ok := pqAlgorithmForOID(spki.Algorithm.Algorithm); ok {
		if len(spki.Algorithm.Parameters.FullBytes) != 0 {
			return nil, fmt.Errorf("piv: subject public key parameters must be absent for %s", spki.Algorithm.Algorithm)
		}
		if err := validatePQPublicKey(algorithm, spki.PublicKey.Bytes); err != nil {
			return nil, err
		}
		return &OpaquePublicKey{Algorithm: algorithm, Raw: bytes.Clone(spki.PublicKey.Bytes)}, nil
	}
	// X25519 is supported by ParsePKIXPublicKey even on Go versions that
	// leave Certificate.PublicKey unset for this OID.
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		if spki.Algorithm.Algorithm.Equal(oidX25519) {
			return nil, fmt.Errorf("piv: parse X25519 subject public key: %w", err)
		}
		return nil, &UnsupportedPublicKeyError{Detail: fmt.Sprintf("subject algorithm %s: %v", spki.Algorithm.Algorithm, err)}
	}
	if rsaKey, ok := key.(*rsa.PublicKey); ok && !bytes.Equal(x509.MarshalPKCS1PublicKey(rsaKey), spki.PublicKey.Bytes) {
		return nil, fmt.Errorf("piv: malformed RSA subject public key")
	}
	return key, nil
}

// MarshalPKIXPublicKey encodes a Go public key or an algorithm-tagged
// OpaquePublicKey as DER SubjectPublicKeyInfo.
func MarshalPKIXPublicKey(key crypto.PublicKey) ([]byte, error) {
	switch k := key.(type) {
	case OpaquePublicKey:
		return MarshalPKIXPublicKey(&k)
	case *OpaquePublicKey:
		algorithm, err := PublicKeyAlgorithm(k)
		if err != nil {
			return nil, err
		}
		switch algorithm {
		case AlgEd25519:
			return x509.MarshalPKIXPublicKey(ed25519.PublicKey(k.Raw))
		case AlgX25519:
			public, err := ecdh.X25519().NewPublicKey(k.Raw)
			if err != nil {
				return nil, err
			}
			return x509.MarshalPKIXPublicKey(public)
		default:
			if err := validatePQPublicKey(algorithm, k.Raw); err != nil {
				return nil, err
			}
			oid, _ := pqOIDForAlgorithm(algorithm)
			return asn1.Marshal(subjectPublicKeyInfo{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
				PublicKey: asn1.BitString{Bytes: k.Raw, BitLength: 8 * len(k.Raw)},
			})
		}
	default:
		return x509.MarshalPKIXPublicKey(key)
	}
}

// CertificateSubjectPublicKey extracts the key from a parsed certificate.
// X25519, ML-DSA and ML-KEM use OpaquePublicKey for PIV slot comparisons.
func CertificateSubjectPublicKey(cert *x509.Certificate) (crypto.PublicKey, error) {
	if cert == nil {
		return nil, fmt.Errorf("piv: certificate is required")
	}
	key, err := ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	if public, ok := key.(*ecdh.PublicKey); ok && public.Curve() == ecdh.X25519() {
		return &OpaquePublicKey{Algorithm: AlgX25519, Raw: public.Bytes()}, nil
	}
	return key, nil
}
