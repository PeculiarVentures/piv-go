package adapters

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/PeculiarVentures/piv-go/piv"
)

var oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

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
// import. It checks the encoding and supported PIV key profiles without
// verifying the certificate's signature, trust or revocation.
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
	key, err := piv.CertificateSubjectPublicKey(cert)
	if err != nil {
		var unsupported *piv.UnsupportedPublicKeyError
		if errors.As(err, &unsupported) {
			return nil, fmt.Errorf("%w: %w", ErrCertificateKeyUnsupported, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrInvalidCertificate, err)
	}
	algorithm, err := piv.PublicKeyAlgorithm(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificateKeyUnsupported, err)
	}
	if err := validateCertificateImportKeyUsage(cert, algorithm); err != nil {
		return nil, err
	}
	return key, nil
}

// Enforce the RFC 8410, RFC 9881 and RFC 9935 key usages when installing a
// certificate. Slot inspection can still extract keys from older certificates.
func validateCertificateImportKeyUsage(cert *x509.Certificate, algorithm byte) error {
	if algorithm != piv.AlgX25519 && !piv.IsMLDSAAlgorithm(algorithm) && !piv.IsMLKEMAlgorithm(algorithm) {
		return nil
	}
	for _, extension := range cert.Extensions {
		if !extension.Id.Equal(oidKeyUsage) {
			continue
		}
		var bits asn1.BitString
		rest, err := asn1.Unmarshal(extension.Value, &bits)
		if err != nil || len(rest) != 0 || bits.BitLength == 0 || bits.BitLength > 9 || bits.At(bits.BitLength-1) == 0 {
			return fmt.Errorf("%w: malformed keyUsage extension", ErrInvalidCertificate)
		}
		usage := cert.KeyUsage
		switch {
		case algorithm == piv.AlgX25519:
			switch usage {
			case x509.KeyUsageKeyAgreement, x509.KeyUsageKeyAgreement | x509.KeyUsageEncipherOnly, x509.KeyUsageKeyAgreement | x509.KeyUsageDecipherOnly:
			default:
				return fmt.Errorf("%w: invalid X25519 keyUsage, expected keyAgreement with at most one direction bit", ErrInvalidCertificate)
			}
		case piv.IsMLDSAAlgorithm(algorithm):
			const signingUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageCertSign | x509.KeyUsageCRLSign
			if usage == 0 || usage&^signingUsage != 0 {
				return fmt.Errorf("%w: invalid ML-DSA keyUsage, expected signing usage", ErrInvalidCertificate)
			}
		default:
			if usage != x509.KeyUsageKeyEncipherment {
				return fmt.Errorf("%w: invalid ML-KEM keyUsage, expected keyEncipherment", ErrInvalidCertificate)
			}
		}
	}
	return nil
}
