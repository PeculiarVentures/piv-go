package adapters

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestCertificateImportMatchesClassicalSubjectKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	otherRSAKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	p256, differentP256 := certificateTestECKey(elliptic.P256(), 1), certificateTestECKey(elliptic.P256(), 2)
	p384, differentP384 := certificateTestECKey(elliptic.P384(), 1), certificateTestECKey(elliptic.P384(), 2)
	edKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	differentEdKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	modulus := append([]byte{0, 0}, rsaKey.N.Bytes()...)
	rsaFields := iso7816.EncodeTLV(0x81, modulus)
	rsaFields = append(rsaFields, iso7816.EncodeTLV(0x82, []byte{0, 1, 0, 1})...)
	paddedRSA, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, rsaFields)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                        string
		certificate, slotKey, other crypto.PublicKey
	}{
		{"RSA modulus", &rsaKey.PublicKey, paddedRSA, &otherRSAKey.PublicKey},
		{"RSA exponent", &rsaKey.PublicKey, paddedRSA, &rsa.PublicKey{N: rsaKey.N, E: 3}},
		{"P-256", p256, p256, differentP256},
		{"P-384", p384, p384, differentP384},
		{"EC curve", p256, p256, p384},
		{"key type", p256, p256, &rsaKey.PublicKey},
		{"native and opaque Ed25519", edKey, &piv.OpaquePublicKey{Algorithm: piv.AlgEd25519, Raw: edKey}, differentEdKey},
		{"Ed25519 and equal-length X25519", edKey, edKey, &piv.OpaquePublicKey{Algorithm: piv.AlgX25519, Raw: edKey}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certKey, err := ParseCertificateImportKey(certificateTestDER(t, tc.certificate))
			if err != nil {
				t.Fatal(err)
			}
			description := SlotDescription{Slot: piv.SlotSignature, KeyState: SlotStateUnknown, CertState: SlotStateAbsent, PublicKeySource: PublicKeySourceStoredTemplate, PublicKey: tc.slotKey}
			if err := description.ValidateCertificateKey(certKey); err != nil {
				t.Fatalf("matching key rejected: %v", err)
			}
			description.PublicKey = tc.other
			if err := description.ValidateCertificateKey(certKey); !errors.Is(err, ErrCertificateKeyMismatch) {
				t.Fatalf("non-matching key error = %v", err)
			}
		})
	}
	description := SlotDescription{Slot: piv.SlotSignature, KeyState: SlotStateUnknown, CertState: SlotStatePresent, PublicKeySource: PublicKeySourceStoredTemplate,
		PublicKey: edKey, StoredTemplateKey: &piv.OpaquePublicKey{Raw: edKey}}
	if err := description.ValidateCertificateKey(edKey); !errors.Is(err, ErrCertificateKeyUnsupported) {
		t.Fatalf("certificate-refined ambiguous template got %v", err)
	}
	if _, err := ParseCertificateImportKey(certificateTestDER(t, certificateTestECKey(elliptic.P521(), 1))); !errors.Is(err, ErrCertificateKeyUnsupported) {
		t.Fatalf("unsupported curve error = %v", err)
	}
}

func TestCertificateImportRejectsExtraRSAPublicKeyFields(t *testing.T) {
	key := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 1023), E: 65537}
	der := certificateTestDER(t, key)
	malformed, err := asn1.Marshal(struct {
		N        *big.Int
		E, Extra int
	}{key.N, key.E, 17})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var spki struct {
		Algorithm asn1.RawValue
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(parsed.RawSubjectPublicKeyInfo, &spki); err != nil {
		t.Fatal(err)
	}
	spki.Key = asn1.BitString{Bytes: malformed, BitLength: 8 * len(malformed)}
	newSPKI, err := asn1.Marshal(spki)
	if err != nil {
		t.Fatal(err)
	}
	mutated := replaceCertificateTestSPKI(t, der, parsed.RawSubjectPublicKeyInfo, newSPKI)
	if _, err := ParseCertificateImportKey(mutated); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("extra RSA field error = %v", err)
	}
}

func TestCertificateImportMatchesMLDSAParameters(t *testing.T) {
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	template := &piv.MLDSACertificateTemplate{SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: start.Add(time.Hour)}
	for _, algorithm := range []byte{piv.AlgMLDSA44, piv.AlgMLDSA65, piv.AlgMLDSA87} {
		t.Run(string(NormalizeKeyAlgorithm(algorithm)), func(t *testing.T) {
			length, _ := piv.MLDSAPublicKeyLength(algorithm)
			sigLength, _ := piv.MLDSASignatureLength(piv.AlgMLDSA44)
			key := &piv.OpaquePublicKey{Algorithm: algorithm, Raw: bytes.Repeat([]byte{0x6F}, length)}
			// Use a constant issuer variant to keep the subject parameter set independent.
			tbs, err := piv.MarshalMLDSATBSCertificate(template, piv.AlgMLDSA44, key)
			if err != nil {
				t.Fatal(err)
			}
			der, err := piv.AssembleMLDSACertificate(tbs, make([]byte, sigLength), piv.AlgMLDSA44)
			if err != nil {
				t.Fatal(err)
			}
			certKey, err := ParseCertificateImportKey(der)
			if err != nil {
				t.Fatal(err)
			}
			d := SlotDescription{Slot: piv.SlotSignature, KeyState: SlotStatePresent, CertState: SlotStateAbsent, PublicKeySource: PublicKeySourceMetadata, PublicKey: key}
			if err := d.ValidateCertificateKey(certKey); err != nil {
				t.Fatalf("matching ML-DSA key error = %v", err)
			}
			key.Raw[0] ^= 1
			if err := d.ValidateCertificateKey(certKey); !errors.Is(err, ErrCertificateKeyMismatch) {
				t.Fatalf("different ML-DSA key error = %v", err)
			}
			var outer asn1.RawValue
			if _, err := asn1.Unmarshal(der, &outer); err != nil {
				t.Fatal(err)
			}
			withExtraField := certificateTestSequence(t, append(bytes.Clone(outer.Bytes), asn1.NullBytes...))
			if _, err := ParseCertificateImportKey(withExtraField); !errors.Is(err, ErrInvalidCertificate) {
				t.Fatalf("extra certificate field error = %v", err)
			}
		})
	}
}

func TestCertificateImportAllowsClassicalIssuerForMLDSASubject(t *testing.T) {
	der := certificateTestDER(t, certificateTestECKey(elliptic.P256(), 1))
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	length, _ := piv.MLDSAPublicKeyLength(piv.AlgMLDSA65)
	key := &piv.OpaquePublicKey{Algorithm: piv.AlgMLDSA65, Raw: make([]byte, length)}
	spki, err := piv.MarshalMLDSAPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	der = replaceCertificateTestSPKI(t, der, parsed.RawSubjectPublicKeyInfo, spki)
	got, err := ParseCertificateImportKey(der)
	if err != nil || !piv.PublicKeysEqual(got, key) {
		t.Fatalf("classical issuer with ML-DSA subject error = %v", err)
	}
}

func TestCertificateImportRejectsMalformedMLDSASignatureEncoding(t *testing.T) {
	const algorithm = piv.AlgMLDSA44
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	template := &piv.MLDSACertificateTemplate{SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: start.Add(time.Hour)}
	length, _ := piv.MLDSAPublicKeyLength(algorithm)
	key := &piv.OpaquePublicKey{Algorithm: algorithm, Raw: make([]byte, length)}
	tbs, err := piv.MarshalMLDSATBSCertificate(template, algorithm, key)
	if err != nil {
		t.Fatal(err)
	}
	issuerOID, _ := piv.MLDSAOIDForAlgorithm(algorithm)
	der, err := asn1.Marshal(struct {
		TBS                asn1.RawValue
		SignatureAlgorithm struct{ Algorithm asn1.ObjectIdentifier }
		Signature          asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, struct{ Algorithm asn1.ObjectIdentifier }{issuerOID}, asn1.BitString{Bytes: []byte{1}, BitLength: 8}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCertificateImportKey(der); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("malformed ML-DSA profile error = %v", err)
	}
}

func certificateTestECKey(curve elliptic.Curve, scalar byte) *ecdsa.PublicKey {
	x, y := curve.ScalarBaseMult([]byte{scalar})
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
}

func certificateTestDER(t *testing.T, publicKey crypto.PublicKey) []byte {
	t.Helper()
	issuer := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func replaceCertificateTestSPKI(t *testing.T, der, spki, replacement []byte) []byte {
	t.Helper()
	var certificate asn1.RawValue
	if _, err := asn1.Unmarshal(der, &certificate); err != nil {
		t.Fatal(err)
	}
	var tbs asn1.RawValue
	outerTail, err := asn1.Unmarshal(certificate.Bytes, &tbs)
	if err != nil {
		t.Fatal(err)
	}
	tbsDER := certificateTestSequence(t, bytes.Replace(tbs.Bytes, spki, replacement, 1))
	return certificateTestSequence(t, append(tbsDER, outerTail...))
}

func certificateTestSequence(t *testing.T, contents []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: contents})
	if err != nil {
		t.Fatal(err)
	}
	return der
}
