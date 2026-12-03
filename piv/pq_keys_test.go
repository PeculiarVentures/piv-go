package piv

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"testing"
)

func TestPQPKCS8PrivateKey(t *testing.T) {
	for _, algorithm := range []byte{AlgMLDSA44, AlgMLDSA65, AlgMLDSA87, AlgMLKEM512, AlgMLKEM768, AlgMLKEM1024} {
		t.Run(fmt.Sprintf("%02x", algorithm), func(t *testing.T) {
			seed := bytes.Repeat([]byte{0x23}, MLDSASeedLength)
			var public, private interface{ MarshalBinary() ([]byte, error) }
			if scheme := mlkemScheme(algorithm); scheme != nil {
				seed = bytes.Repeat([]byte{0x23}, MLKEMSeedLength)
				public, private = scheme.DeriveKeyPair(seed)
			} else {
				public, private = mldsaScheme(algorithm).DeriveKey(seed)
			}
			expanded, err := private.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			pub, err := public.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if IsMLKEMAlgorithm(algorithm) {
				other, err := MLKEMEncapsulationKeyFromSeed(algorithm, seed)
				if err != nil || !bytes.Equal(other, pub) {
					t.Fatalf("existing ML-KEM derivation disagrees with PKCS #8: %v", err)
				}
			}
			oid, _ := pqOIDForAlgorithm(algorithm)
			info := pqPrivateKeyInfo{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid}}
			seedDER := asn1TestMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Bytes: seed})
			both := func(expanded []byte) []byte {
				return asn1TestMarshal(t, struct{ Seed, Expanded []byte }{seed, expanded})
			}
			wrongExpanded := bytes.Clone(expanded)
			wrongExpanded[len(wrongExpanded)-1] ^= 1
			wrongPublic := bytes.Clone(pub)
			wrongPublic[0] ^= 1
			for _, tc := range []struct {
				name          string
				value         []byte
				public        []byte
				wantError     bool
				wantSeedError bool
			}{
				{name: "seed", value: seedDER},
				{name: "both", value: both(expanded)},
				{name: "embedded public key", value: seedDER, public: pub},
				{name: "expanded only", value: asn1TestMarshal(t, expanded), wantError: true, wantSeedError: true},
				{name: "wrong expanded key", value: both(wrongExpanded), wantError: true},
				{name: "wrong public key", value: seedDER, public: wrongPublic, wantError: true},
				{name: "unexpected nested field", value: asn1TestMarshal(t, struct {
					Seed, Expanded []byte
					Extra          int
				}{seed, expanded, 2}), wantError: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					fields := info
					fields.PrivateKey = tc.value
					if tc.public != nil {
						fields.Version = 1
						fields.PublicKey = asn1.BitString{Bytes: tc.public, BitLength: 8 * len(tc.public)}
					}
					der := asn1TestMarshal(t, fields)
					original := bytes.Clone(der)
					key, err := ParsePQPKCS8PrivateKey(der)
					if (err != nil) != tc.wantError || errors.Is(err, ErrPrivateKeySeedRequired) != tc.wantSeedError {
						t.Fatalf("parse error = %v", err)
					}
					if err == nil && (key.Algorithm != algorithm || !bytes.Equal(key.Raw, seed)) {
						t.Fatal("parsed key differs from original")
					}
					if !bytes.Equal(der, original) {
						t.Fatal("parser changed caller's DER")
					}
				})
			}
		})
	}
}

func TestPKIXPublicKeyForKeyAgreement(t *testing.T) {
	xkey, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x47}, 32))
	if err != nil {
		t.Fatal(err)
	}
	keys := []*OpaquePublicKey{{Algorithm: AlgX25519, Raw: xkey.PublicKey().Bytes()}}
	for _, algorithm := range []byte{AlgMLKEM512, AlgMLKEM768, AlgMLKEM1024} {
		raw, err := MLKEMEncapsulationKeyFromSeed(algorithm, make([]byte, MLKEMSeedLength))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, &OpaquePublicKey{Algorithm: algorithm, Raw: raw})
	}
	for _, key := range keys {
		t.Run(fmt.Sprintf("%02x", key.Algorithm), func(t *testing.T) {
			der, err := MarshalPKIXPublicKey(key)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParsePKIXPublicKey(der)
			if err != nil || !PublicKeysEqual(got, key) {
				t.Fatalf("public key did not round-trip: %v", err)
			}
			var spki subjectPublicKeyInfo
			if _, err := asn1.Unmarshal(der, &spki); err != nil {
				t.Fatal(err)
			}
			bad := spki
			bad.Algorithm.Parameters = asn1.NullRawValue
			if _, err := ParsePKIXPublicKey(asn1TestMarshal(t, bad)); err == nil {
				t.Fatal("accepted forbidden NULL parameters")
			}
			bad = spki
			bad.PublicKey.Bytes = bytes.Clone(spki.PublicKey.Bytes)
			bad.PublicKey.Bytes[len(bad.PublicKey.Bytes)-1] &^= 1
			bad.PublicKey.BitLength--
			if _, err := ParsePKIXPublicKey(asn1TestMarshal(t, bad)); err == nil {
				t.Fatal("accepted non-byte-aligned key")
			}
			if IsMLKEMAlgorithm(key.Algorithm) {
				bad = spki
				bad.PublicKey.Bytes = bytes.Clone(spki.PublicKey.Bytes)
				bad.PublicKey.Bytes[0], bad.PublicKey.Bytes[1] = 0xff, 0xff
				if _, err := ParsePKIXPublicKey(asn1TestMarshal(t, bad)); err == nil {
					t.Fatal("accepted an out-of-range coefficient")
				}
			}
		})
	}
}

func TestPQPKCS8ValidatesAttributes(t *testing.T) {
	info := pqPrivateKeyInfo{
		Algorithm:  pkix.AlgorithmIdentifier{Algorithm: MLDSAOID44},
		PrivateKey: asn1TestMarshal(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Bytes: make([]byte, MLDSASeedLength)}),
		Attributes: []pqPrivateKeyAttribute{{
			Type:   asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20},
			Values: []asn1.RawValue{{FullBytes: asn1TestMarshal(t, "test key")}},
		}},
	}
	if _, err := ParsePQPKCS8PrivateKey(asn1TestMarshal(t, info)); err != nil {
		t.Fatalf("valid PKCS #8 attribute: %v", err)
	}
	info.Attributes = nil
	var sequence asn1.RawValue
	if _, err := asn1.Unmarshal(asn1TestMarshal(t, info), &sequence); err != nil {
		t.Fatal(err)
	}
	sequence.FullBytes = nil
	sequence.Bytes = append(sequence.Bytes, 0xa0, 0x01, 0xff)
	if _, err := ParsePQPKCS8PrivateKey(asn1TestMarshal(t, sequence)); err == nil {
		t.Fatal("accepted malformed PKCS #8 attributes")
	}
}

func asn1TestMarshal(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
