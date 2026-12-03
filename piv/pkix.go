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

var (
	oidX25519   = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}
)

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// ParsePKIXPublicKey parses DER SubjectPublicKeyInfo. ML-DSA and ML-KEM
// keys use OpaquePublicKey across Go versions.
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

// CertificateSubjectPublicKey extracts the key from a parsed certificate and
// validates the key usage of X25519, ML-DSA, and ML-KEM when present.
// It does not verify the certificate signature or trust chain.
func CertificateSubjectPublicKey(cert *x509.Certificate) (crypto.PublicKey, error) {
	if cert == nil {
		return nil, fmt.Errorf("piv: certificate is required")
	}
	key, err := ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, err
	}
	algorithm, _ := PublicKeyAlgorithm(key)
	if algorithm != AlgX25519 && !IsMLDSAAlgorithm(algorithm) && !IsMLKEMAlgorithm(algorithm) {
		return key, nil
	}
	for _, extension := range cert.Extensions {
		if !extension.Id.Equal(oidKeyUsage) {
			continue
		}
		var bits asn1.BitString
		rest, err := asn1.Unmarshal(extension.Value, &bits)
		if err != nil || len(rest) != 0 || bits.BitLength == 0 || bits.BitLength > 9 || bits.At(bits.BitLength-1) == 0 {
			return nil, fmt.Errorf("piv: malformed keyUsage extension")
		}
		usage := cert.KeyUsage
		switch {
		case algorithm == AlgX25519:
			switch usage {
			case x509.KeyUsageKeyAgreement, x509.KeyUsageKeyAgreement | x509.KeyUsageEncipherOnly, x509.KeyUsageKeyAgreement | x509.KeyUsageDecipherOnly:
			default:
				return nil, fmt.Errorf("piv: invalid X25519 keyUsage, expected keyAgreement with at most one direction bit")
			}
		case IsMLDSAAlgorithm(algorithm):
			const signingUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageCertSign | x509.KeyUsageCRLSign
			if usage == 0 || usage&^signingUsage != 0 {
				return nil, fmt.Errorf("piv: invalid ML-DSA keyUsage, expected signing usage")
			}
		default:
			if usage != x509.KeyUsageKeyEncipherment {
				return nil, fmt.Errorf("piv: invalid ML-KEM keyUsage, expected keyEncipherment")
			}
		}
	}
	if public, ok := key.(*ecdh.PublicKey); ok && algorithm == AlgX25519 {
		return &OpaquePublicKey{Algorithm: algorithm, Raw: public.Bytes()}, nil
	}
	return key, nil
}
