package adapters

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/PeculiarVentures/piv-go/piv"
)

var (
	// ErrCertificateKeyUnavailable reports that the slot has no usable public key evidence.
	ErrCertificateKeyUnavailable = fmt.Errorf("certificate import requires an available slot public key: %w", piv.ErrPublicKeyNotFound)
	// ErrCertificateSlotEmpty reports that inspection confirmed the absence of a
	// private key. It wraps ErrCertificateKeyUnavailable.
	ErrCertificateSlotEmpty = fmt.Errorf("slot has no private key: %w", ErrCertificateKeyUnavailable)
	// ErrCertificateKeyMismatch reports that a supported certificate public key differs from the slot key.
	ErrCertificateKeyMismatch = fmt.Errorf("certificate public key does not match the slot key: %w", piv.ErrPublicKeyConflict)
	// ErrCertificateKeyUnsupported reports a key representation or profile that cannot be compared.
	ErrCertificateKeyUnsupported = errors.New("unsupported public key for certificate import")
	// ErrCertificateKeyInconsistent reports malformed or contradictory slot evidence.
	ErrCertificateKeyInconsistent = errors.New("inconsistent public key evidence for certificate import")
	// ErrCertificateKeyRead reports a failure to read slot evidence and wraps its cause.
	ErrCertificateKeyRead = errors.New("could not read slot evidence for certificate import")
	// ErrInvalidCertificate reports malformed input certificate DER or SubjectPublicKeyInfo.
	ErrInvalidCertificate = errors.New("invalid X.509 certificate")
	// ErrCertificateKeyStorageUnavailable reports that installation cannot preserve the slot key representation.
	ErrCertificateKeyStorageUnavailable = errors.New("certificate import cannot preserve the stored public key")
)

// CertificateImportEvidenceError classifies an inspection error while preserving
// the cause, which may carry a card status or transport error.
func CertificateImportEvidenceError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, piv.ErrMalformedPublicObject), errors.Is(err, piv.ErrPublicKeyConflict):
		return fmt.Errorf("%w: %w", ErrCertificateKeyInconsistent, err)
	default:
		return fmt.Errorf("%w: %w", ErrCertificateKeyRead, err)
	}
}

// ParseCertificateImportKey parses the subject key of a DER certificate for
// import. It checks the encoding and supported PIV key parameters, including
// ML-DSA, without verifying the certificate's signature, trust or revocation.
func ParseCertificateImportKey(der []byte) (crypto.PublicKey, error) {
	// Both the X.509 parser and ASN.1 struct decoding can ignore excess
	// SEQUENCE members. Capture any fourth element to enforce the envelope.
	var outer struct {
		TBS                asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		Signature          asn1.BitString
		Extra              asn1.RawValue `asn1:"optional"`
	}
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCertificate, err)
	}
	if len(rest) != 0 || len(outer.Extra.FullBytes) != 0 {
		return nil, fmt.Errorf("%w: extra data after certificate signature", ErrInvalidCertificate)
	}
	var tbs struct {
		Version      int `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber *big.Int
		Signature    pkix.AlgorithmIdentifier
		Issuer       asn1.RawValue
		Validity     asn1.RawValue
		Subject      asn1.RawValue
		PublicKey    asn1.RawValue
		IssuerUID    asn1.BitString `asn1:"optional,tag:1"`
		SubjectUID   asn1.BitString `asn1:"optional,tag:2"`
		Extensions   asn1.RawValue  `asn1:"optional,tag:3"`
		Extra        asn1.RawValue  `asn1:"optional"`
	}
	rest, err = asn1.Unmarshal(outer.TBS.FullBytes, &tbs)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed TBSCertificate: %w", ErrInvalidCertificate, err)
	}
	if len(rest) != 0 || len(tbs.Extra.FullBytes) != 0 ||
		tbs.Version < 1 && (tbs.IssuerUID.Bytes != nil || tbs.SubjectUID.Bytes != nil) ||
		tbs.Version < 2 && len(tbs.Extensions.FullBytes) != 0 {
		return nil, fmt.Errorf("%w: unexpected TBSCertificate fields", ErrInvalidCertificate)
	}
	if len(tbs.Extensions.FullBytes) != 0 {
		var extensions []pkix.Extension
		rest, err := asn1.Unmarshal(tbs.Extensions.Bytes, &extensions)
		if !tbs.Extensions.IsCompound || err != nil || len(rest) != 0 || len(extensions) == 0 {
			return nil, fmt.Errorf("%w: malformed TBSCertificate extensions", ErrInvalidCertificate)
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCertificate, err)
	}
	if algorithm, ok := piv.MLDSAAlgorithmForOID(outer.SignatureAlgorithm.Algorithm); ok {
		size, _ := piv.MLDSASignatureLength(algorithm)
		if len(outer.SignatureAlgorithm.Parameters.FullBytes) != 0 || len(tbs.Signature.Parameters.FullBytes) != 0 ||
			!outer.SignatureAlgorithm.Algorithm.Equal(tbs.Signature.Algorithm) ||
			outer.Signature.BitLength != 8*len(outer.Signature.Bytes) || len(outer.Signature.Bytes) != size {
			return nil, fmt.Errorf("%w: invalid ML-DSA signature parameters or length", ErrInvalidCertificate)
		}
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err = asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid subject public key: %w", ErrInvalidCertificate, err)
	}
	// Unmarshal permits extra SEQUENCE members, and x509 can right-align a
	// BIT STRING. Require exactly the SPKI fields and a byte-aligned key.
	encoded, err := asn1.Marshal(spki)
	if err != nil || len(rest) != 0 || !bytes.Equal(encoded, cert.RawSubjectPublicKeyInfo) || spki.PublicKey.BitLength != 8*len(spki.PublicKey.Bytes) {
		return nil, fmt.Errorf("%w: malformed SubjectPublicKeyInfo", ErrInvalidCertificate)
	}
	key := cert.PublicKey
	if algorithm, ok := piv.MLDSAAlgorithmForOID(spki.Algorithm.Algorithm); ok {
		size, _ := piv.MLDSAPublicKeyLength(algorithm)
		if len(spki.Algorithm.Parameters.FullBytes) != 0 || len(spki.PublicKey.Bytes) != size {
			return nil, fmt.Errorf("%w: invalid ML-DSA subject public key parameters or length", ErrInvalidCertificate)
		}
		key = &piv.OpaquePublicKey{Algorithm: algorithm, Raw: spki.PublicKey.Bytes}
	}
	if rsaKey, ok := key.(*rsa.PublicKey); ok && !bytes.Equal(x509.MarshalPKCS1PublicKey(rsaKey), spki.PublicKey.Bytes) {
		// Comparing the canonical PKCS #1 encoding also rules out trailing
		// data or extra SEQUENCE members ignored by the X.509 parser.
		return nil, fmt.Errorf("%w: malformed RSA subject public key", ErrInvalidCertificate)
	}
	if _, err := piv.PublicKeyAlgorithm(key); err != nil {
		return nil, fmt.Errorf("%w: certificate subject algorithm %s: %w", ErrCertificateKeyUnsupported, spki.Algorithm.Algorithm, err)
	}
	return key, nil
}
