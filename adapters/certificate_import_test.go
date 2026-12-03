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
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"os"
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

func TestCertificateImportValidatesMLDSAKeyUsage(t *testing.T) {
	issuer := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	size, _ := piv.MLDSAPublicKeyLength(piv.AlgMLDSA44)
	subjectKey := &piv.OpaquePublicKey{Algorithm: piv.AlgMLDSA44, Raw: make([]byte, size)}
	spki, err := piv.MarshalPKIXPublicKey(subjectKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		usage x509.KeyUsage
		valid bool
	}{
		{name: "signing", usage: x509.KeyUsageDigitalSignature, valid: true},
		{name: "encipherment", usage: x509.KeyUsageKeyEncipherment},
		{name: "signing and agreement", usage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement},
		{name: "signing and encipherment", usage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := &x509.Certificate{SerialNumber: big.NewInt(1), KeyUsage: tc.usage}
			der, err := x509.CreateCertificate(rand.Reader, template, template, issuer.Public(), issuer)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			der = replaceCertificateTestSPKI(t, der, cert.RawSubjectPublicKeyInfo, spki)
			_, err = ParseCertificateImportKey(der)
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrInvalidCertificate) {
				t.Fatalf("ParseCertificateImportKey() = %v", err)
			}
			read, key, err := piv.ParseCertificateWithPublicKey(der)
			if err != nil || read == nil || read.KeyUsage != tc.usage || !piv.PublicKeysEqual(key, subjectKey) {
				t.Fatalf("installed certificate could not be read with its original public key: %v", err)
			}
		})
	}
}

func TestCertificateImportRejectsNoncanonicalKeyUsage(t *testing.T) {
	der, err := os.ReadFile("../piv/testdata/key-agreement-x25519.der")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCertificateImportKey(der); err != nil {
		t.Fatalf("valid X25519 certificate: %v", err)
	}
	canonical := []byte{0x03, 0x02, 0x03, 0x08}
	if !bytes.Contains(der, canonical) {
		t.Fatal("fixture is missing the expected keyUsage encoding")
	}
	der = bytes.Replace(der, canonical, []byte{0x03, 0x02, 0x00, 0x08}, 1)
	if _, err := ParseCertificateImportKey(der); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("accepted noncanonical keyUsage: %v", err)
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

func TestCertificateImportRejectsExtraTBSCertificateFields(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	outer := certificateTestFields(t, certificateTestDER(t, key.Public()))
	tbs := certificateTestFields(t, outer[0].FullBytes)
	tbs = append(tbs, asn1.RawValue{FullBytes: asn1.NullBytes})
	outer[0] = certificateTestRawValue(t, tbs)
	outer[2] = certificateTestRawValue(t, asn1.BitString{Bytes: ed25519.Sign(key, outer[0].FullBytes), BitLength: 8 * ed25519.SignatureSize})
	if _, err := ParseCertificateImportKey(certificateTestMarshal(t, outer)); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("extra TBS field error = %v", err)
	}
}

func TestCertificateImportValidatesMLDSAIssuerForClassicalSubject(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public()
	length, _ := piv.MLDSASignatureLength(piv.AlgMLDSA44)
	for _, tc := range []struct {
		name       string
		parameters asn1.RawValue
		signature  asn1.BitString
		valid      bool
	}{
		{name: "valid", signature: asn1.BitString{Bytes: make([]byte, length), BitLength: 8 * length}, valid: true},
		{name: "short", signature: asn1.BitString{Bytes: []byte{1}, BitLength: 8}},
		{name: "unused bits", signature: asn1.BitString{Bytes: make([]byte, length), BitLength: 8*length - 1}},
		{name: "parameters", parameters: asn1.RawValue{FullBytes: asn1.NullBytes}, signature: asn1.BitString{Bytes: make([]byte, length), BitLength: 8 * length}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outer := certificateTestFields(t, certificateTestDER(t, key))
			tbs := certificateTestFields(t, outer[0].FullBytes)
			algorithm := certificateTestRawValue(t, pkix.AlgorithmIdentifier{Algorithm: piv.MLDSAOID44, Parameters: tc.parameters})
			tbs[2], outer[1] = algorithm, algorithm
			outer[0], outer[2] = certificateTestRawValue(t, tbs), certificateTestRawValue(t, tc.signature)
			got, err := ParseCertificateImportKey(certificateTestMarshal(t, outer))
			if tc.valid {
				if err != nil || !piv.PublicKeysEqual(got, key) {
					t.Fatalf("classical subject with ML-DSA issuer key = %v, error = %v", got, err)
				}
			} else if !errors.Is(err, ErrInvalidCertificate) {
				t.Fatalf("invalid ML-DSA issuer encoding error = %v", err)
			}
		})
	}
}

func TestCertificateImportTBSCertificateVersionsAndOptionalFields(t *testing.T) {
	key := certificateTestECKey(elliptic.P256(), 1)
	issuerUID := asn1.RawValue{Class: 2, Tag: 1, Bytes: []byte{0, 1}}
	subjectUID := asn1.RawValue{Class: 2, Tag: 2, Bytes: []byte{0, 2}}
	extensions := asn1.RawValue{Class: 2, Tag: 3, IsCompound: true, Bytes: certificateTestMarshal(t, []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: asn1.NullBytes}})}
	for _, tc := range []struct {
		name    string
		version int
		tail    []asn1.RawValue
		valid   bool
	}{
		{name: "v1", version: 0, valid: true},
		{name: "v2 unique ids", version: 1, tail: []asn1.RawValue{issuerUID, subjectUID}, valid: true},
		{name: "v3 extensions", version: 2, tail: []asn1.RawValue{issuerUID, subjectUID, extensions}, valid: true},
		{name: "v1 unique id", version: 0, tail: []asn1.RawValue{issuerUID}},
		{name: "v2 extensions", version: 1, tail: []asn1.RawValue{extensions}},
		{name: "out of order", version: 2, tail: []asn1.RawValue{subjectUID, issuerUID}},
		{name: "duplicate extensions", version: 2, tail: []asn1.RawValue{extensions, extensions}},
		{name: "invalid issuer UID padding", version: 2, tail: []asn1.RawValue{{Class: 2, Tag: 1, Bytes: []byte{8, 0}}}},
		{name: "constructed subject UID", version: 2, tail: []asn1.RawValue{{Class: 2, Tag: 2, IsCompound: true, Bytes: []byte{0, 2}}}},
		{name: "primitive extensions", version: 2, tail: []asn1.RawValue{{Class: 2, Tag: 3, Bytes: extensions.Bytes}}},
		{name: "extra data inside extensions wrapper", version: 2, tail: []asn1.RawValue{{Class: 2, Tag: 3, IsCompound: true, Bytes: append(bytes.Clone(extensions.Bytes), asn1.NullBytes...)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outer := certificateTestFields(t, certificateTestDER(t, key))
			tbs := certificateTestFields(t, outer[0].FullBytes)
			if tc.version == 0 {
				tbs = tbs[1:]
			} else {
				tbs[0] = asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: certificateTestMarshal(t, tc.version)}
			}
			outer[0] = certificateTestRawValue(t, append(tbs, tc.tail...))
			got, err := ParseCertificateImportKey(certificateTestMarshal(t, outer))
			if tc.valid {
				if err != nil || !piv.PublicKeysEqual(got, key) {
					t.Fatalf("valid certificate key = %v, error = %v", got, err)
				}
			} else if !errors.Is(err, ErrInvalidCertificate) {
				t.Fatalf("invalid TBS structure error = %v", err)
			}
		})
	}
}

func certificateTestFields(t *testing.T, der []byte) []asn1.RawValue {
	t.Helper()
	var fields []asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &fields); err != nil || len(rest) != 0 {
		t.Fatalf("parse certificate fields: %v", err)
	}
	return fields
}

func certificateTestMarshal(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func certificateTestRawValue(t *testing.T, value any) asn1.RawValue {
	t.Helper()
	return asn1.RawValue{FullBytes: certificateTestMarshal(t, value)}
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
