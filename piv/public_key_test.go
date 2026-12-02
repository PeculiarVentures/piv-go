package piv

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"math/big"
	"testing"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

func TestStandalonePublicKeyObjectRoundTrip(t *testing.T) {
	curve := elliptic.P256()
	tests := []struct {
		algorithm byte
		key       crypto.PublicKey
	}{
		{AlgECCP256, &ecdsa.PublicKey{Curve: curve, X: curve.Params().Gx, Y: curve.Params().Gy}},
	}
	for _, algorithm := range []byte{AlgEd25519, AlgX25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87, AlgMLKEM512, AlgMLKEM768, AlgMLKEM1024} {
		size, _ := yubiKey6PublicKeyLength(algorithm)
		tests = append(tests, struct {
			algorithm byte
			key       crypto.PublicKey
		}{algorithm, &OpaquePublicKey{Algorithm: algorithm, Raw: bytes.Repeat([]byte{0x42}, size)}})
	}
	for _, tc := range tests {
		data, err := EncodePublicKeyObject(tc.algorithm, tc.key)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > 3052 {
			t.Fatalf("algorithm %02X exceeds YubiKey object capacity", tc.algorithm)
		}
		got, err := ParsePublicKeyObject(data)
		if err != nil || !PublicKeysEqual(got, tc.key) {
			t.Fatalf("algorithm %02X round trip: %v", tc.algorithm, err)
		}
		if opaque, ok := got.(*OpaquePublicKey); ok && opaque.Algorithm != tc.algorithm {
			t.Fatal("lost algorithm context")
		}
		got, err = ParseManagedPublicKeyObject(data)
		if err != nil || !PublicKeysEqual(got, tc.key) {
			t.Fatalf("algorithm %02X managed round trip: %v", tc.algorithm, err)
		}
	}
}

func TestParseManagedPublicKeyObjectRequiresVersionedRecord(t *testing.T) {
	algorithm := iso7816.EncodeTLV(0x80, []byte{AlgEd25519})
	marker := iso7816.EncodeTLV(0x81, []byte("piv-go:public-key:1"))
	template := iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, bytes.Repeat([]byte{0x42}, 32)))
	encode := func(fields ...[]byte) []byte {
		return iso7816.EncodeTLV(0x53, bytes.Join(fields, nil))
	}
	valid := encode(algorithm, marker, template)
	got, err := EncodePublicKeyObject(AlgEd25519, &OpaquePublicKey{Algorithm: AlgEd25519, Raw: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil || !bytes.Equal(got, valid) {
		t.Fatalf("encoded managed record %X, error %v", got, err)
	}
	for _, legacy := range [][]byte{encode(template), encode(algorithm, template)} {
		if _, err := ParsePublicKeyObject(legacy); err != nil {
			t.Fatalf("legacy template unreadable: %v", err)
		}
		if _, err := ParseManagedPublicKeyObject(legacy); !errors.Is(err, ErrMalformedPublicObject) {
			t.Fatalf("legacy accepted as managed: %v", err)
		}
	}
	if _, err := ParseManagedPublicKeyObject(encode()); !errors.Is(err, ErrPublicKeyNotFound) {
		t.Fatalf("empty record error = %v", err)
	}
	if _, err := ParseManagedPublicKeyObject(encode(algorithm)); !errors.Is(err, ErrMalformedPublicObject) {
		t.Fatalf("algorithm-only record error = %v", err)
	}
	mixedCertificate := encode(algorithm, marker, template, iso7816.EncodeTLV(0x70, []byte{0x30, 0}))
	ambiguousTemplate := iso7816.EncodeTLV(0x86, make([]byte, 32))
	ambiguousTemplate = append(ambiguousTemplate, iso7816.EncodeTLV(0x82, nil)...)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"missing algorithm", encode(marker, template)},
		{"missing template", encode(algorithm, marker)},
		{"unsupported version", encode(algorithm, iso7816.EncodeTLV(0x81, []byte("piv-go:public-key:2")), template)},
		{"empty algorithm", encode(iso7816.EncodeTLV(0x80, nil), marker, template)},
		{"unknown field", encode(algorithm, marker, template, iso7816.EncodeTLV(0x82, nil))},
		{"duplicate algorithm", encode(algorithm, algorithm, marker, template)},
		{"duplicate marker", encode(algorithm, marker, marker, template)},
		{"duplicate template", encode(algorithm, marker, template, template)},
		{"unexpected template field", encode(algorithm, marker, iso7816.EncodeTLV(0x7F49, ambiguousTemplate))},
		{"mixed certificate", mixedCertificate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseManagedPublicKeyObject(tc.data); !errors.Is(err, ErrMalformedPublicObject) || errors.Is(err, ErrPublicKeyNotFound) {
				t.Fatalf("claimed record error = %v", err)
			}
			if _, err := ParsePublicKeyObject(tc.data); !errors.Is(err, ErrMalformedPublicObject) {
				t.Fatalf("marked record bypassed format checks in generic parser: %v", err)
			}
		})
	}
	if _, err := ParseCertificateObjectDER(mixedCertificate); err == nil {
		t.Fatal("marked public key record decoded as certificate")
	}
}

func TestRecoveredPublicKeyObjectProvenance(t *testing.T) {
	curve := elliptic.P256()
	key := &ecdsa.PublicKey{Curve: curve, X: curve.Params().Gx, Y: curve.Params().Gy}
	tests := []struct {
		name      string
		encode    func(byte, crypto.PublicKey) ([]byte, error)
		parse     func([]byte) (crypto.PublicKey, bool, error)
		recovered bool
	}{
		{"existing standalone", EncodePublicKeyObject, ParseManagedPublicKeyObjectWithProvenance, false},
		{"recovered standalone", EncodeRecoveredPublicKeyObject, ParseManagedPublicKeyObjectWithProvenance, true},
		{"recovered legacy", EncodeRecoveredPublicKeyTemplateObject, ParsePublicKeyObjectWithProvenance, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			object, err := tc.encode(AlgECCP256, key)
			if err != nil {
				t.Fatal(err)
			}
			got, recovered, err := tc.parse(object)
			if err != nil || recovered != tc.recovered || !PublicKeysEqual(got, key) {
				t.Fatalf("recovered=%t, key=%T, error=%v", recovered, got, err)
			}
		})
	}

	template, err := encodeGeneratedPublicKeyTemplate(AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	legacy := append(template, iso7816.EncodeTLV(0x71, []byte{0})...)
	legacy = append(legacy, iso7816.EncodeTLV(0xFE, nil)...)
	got, recovered, err := ParsePublicKeyObjectWithProvenance(iso7816.EncodeTLV(0x53, legacy))
	if err != nil || recovered || !PublicKeysEqual(got, key) {
		t.Fatalf("unmarked template changed meaning: recovered=%t, error=%v", recovered, err)
	}
	foreign := append(bytes.Clone(legacy), iso7816.EncodeTLV(0x82, []byte("unknown"))...)
	marker := append([]byte(recoveredPublicKeyObjectMarker), AlgECCP256)
	mixed := append(legacy, iso7816.EncodeTLV(0x82, marker)...)
	mixed = append(mixed, iso7816.EncodeTLV(0x70, []byte{0x30, 0})...)
	for _, fields := range [][]byte{foreign, mixed} {
		_, recovered, err := ParsePublicKeyObjectWithProvenance(iso7816.EncodeTLV(0x53, fields))
		if recovered || !errors.Is(err, ErrMalformedPublicObject) {
			t.Fatalf("ambiguous template recognized as recovered: %t, %v", recovered, err)
		}
	}
	ed := &OpaquePublicKey{Algorithm: AlgEd25519, Raw: bytes.Repeat([]byte{0x42}, 32)}
	object, err := EncodeRecoveredPublicKeyTemplateObject(AlgEd25519, ed)
	if err != nil {
		t.Fatal(err)
	}
	got, recovered, err = ParsePublicKeyObjectWithProvenance(object)
	if err != nil || !recovered || !PublicKeysEqual(got, ed) {
		t.Fatalf("recovered legacy template lost algorithm context: %v", err)
	}
}

func TestRecoveredPublicKeyTemplateKeepsErrorDetectionCodeLast(t *testing.T) {
	curve := elliptic.P256()
	key := &ecdsa.PublicKey{Curve: curve, X: curve.Params().Gx, Y: curve.Params().Gy}
	object, err := EncodeRecoveredPublicKeyTemplateObject(AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	outer, rest, err := iso7816.ParseTLV(object)
	if err != nil || len(rest) != 0 || outer.Tag != 0x53 {
		t.Fatalf("invalid recovered object envelope: %v", err)
	}
	fields, err := iso7816.ParseAllTLV(outer.Value)
	if err != nil {
		t.Fatal(err)
	}
	want := []uint{0x7F49, 0x82, 0x71, 0xFE}
	if len(fields) != len(want) {
		t.Fatalf("expected %d fields, got %d", len(want), len(fields))
	}
	for i, tag := range want {
		if fields[i].Tag != tag {
			t.Fatalf("field %d: expected %X, got %X", i, tag, fields[i].Tag)
		}
	}

	// Draft revisions put the recovery marker after FE.
	var previous []byte
	for _, i := range []int{0, 2, 3, 1} {
		previous = append(previous, iso7816.EncodeTLV(fields[i].Tag, fields[i].Value)...)
	}
	got, recovered, err := ParsePublicKeyObjectWithProvenance(iso7816.EncodeTLV(0x53, previous))
	if err != nil || !recovered || !PublicKeysEqual(got, key) {
		t.Fatalf("previous field order lost the recovered key: %v", err)
	}
}

func TestPublicKeyObjectUsesNominalRSAModulusWidth(t *testing.T) {
	for _, tc := range []struct {
		algorithm byte
		nominal   int
		bitsShort int
	}{
		{AlgRSA1024, 1024, 7},
		{AlgRSA2048, 2048, 1},
		{AlgRSA3072, 3072, 2},
		{AlgRSA4096, 4096, 3},
	} {
		modulus := new(big.Int).Lsh(big.NewInt(1), uint(tc.nominal-tc.bitsShort-1))
		modulus.SetBit(modulus, 0, 1)
		key := &rsa.PublicKey{N: modulus, E: 65537}
		gotAlg, err := PublicKeyAlgorithm(key)
		if err != nil || gotAlg != tc.algorithm {
			t.Fatalf("%d-bit modulus algorithm = %02X, error = %v", modulus.BitLen(), gotAlg, err)
		}
		data, err := EncodePublicKeyObject(tc.algorithm, key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseManagedPublicKeyObject(data)
		if err != nil || !PublicKeysEqual(got, key) {
			t.Fatalf("%d-bit modulus round trip: %v", modulus.BitLen(), err)
		}
		if half, err := rsaImportHalfLength(tc.algorithm, &rsa.PrivateKey{PublicKey: *key}); err != nil || half != tc.nominal/16 {
			t.Fatalf("%d-bit modulus import half length = %d, error = %v", modulus.BitLen(), half, err)
		}
	}
	for _, bits := range []int{2040, 2049} {
		modulus := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		key := &rsa.PublicKey{N: modulus, E: 65537}
		if _, err := PublicKeyAlgorithm(key); err == nil {
			t.Fatalf("accepted unsupported %d-bit modulus", bits)
		}
	}
}

func TestPublicKeyObjectRejectsAmbiguousEncoding(t *testing.T) {
	for _, inner := range [][]byte{
		iso7816.EncodeTLV(0x7F49, []byte{0x86}),
		append(iso7816.EncodeTLV(0x7F49, nil), iso7816.EncodeTLV(0x7F49, nil)...),
		append(iso7816.EncodeTLV(0x80, []byte{AlgEd25519}), iso7816.EncodeTLV(0x7F49, append(iso7816.EncodeTLV(0x86, make([]byte, 32)), iso7816.EncodeTLV(0x86, make([]byte, 32))...))...),
		iso7816.EncodeTLV(0x7F49, append(iso7816.EncodeTLV(0x81, nil), iso7816.EncodeTLV(0x82, []byte{0})...)),
		iso7816.EncodeTLV(0x7F49, append(iso7816.EncodeTLV(0x81, []byte{0}), iso7816.EncodeTLV(0x82, []byte{3})...)),
	} {
		if _, err := ParsePublicKeyObject(iso7816.EncodeTLV(0x53, inner)); !errors.Is(err, ErrMalformedPublicObject) {
			t.Fatalf("malformed object accepted or untyped: %X %v", inner, err)
		}
	}
	if _, err := ParsePublicKeyObject([]byte{0x53, 0}); !errors.Is(err, ErrPublicKeyNotFound) || errors.Is(err, ErrMalformedPublicObject) {
		t.Fatalf("empty object: %v", err)
	}
}

func TestPublicKeysEqualRejectsNilMaterial(t *testing.T) {
	for _, key := range []crypto.PublicKey{(*ecdsa.PublicKey)(nil), (*rsa.PublicKey)(nil), &rsa.PublicKey{}, &ecdsa.PublicKey{}} {
		if PublicKeysEqual(key, key) {
			t.Fatal("nil public material compared equal")
		}
	}
}
