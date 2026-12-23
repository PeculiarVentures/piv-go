package safenet

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const fusionImportTestReader = "SafeNet eToken Fusion 0"

func TestFusionImportTargetValidation(t *testing.T) {
	adapter := NewAdapter()
	qualified := adapters.NewSession(nil, adapters.WithReaderName(fusionImportTestReader))
	for _, algorithm := range []byte{piv.AlgECCP256, piv.AlgECCP384, piv.AlgRSA2048, piv.AlgRSA3072} {
		if err := adapter.ValidateImportTarget(qualified, piv.SlotKeyManagement, algorithm, 0, 0); err != nil {
			t.Fatalf("qualified algorithm %02X: %v", algorithm, err)
		}
	}
	for _, tc := range []struct {
		name                  string
		session               *adapters.Session
		slot                  piv.Slot
		algorithm, pin, touch byte
	}{
		{"nil session", nil, piv.SlotKeyManagement, piv.AlgECCP256, 0, 0},
		{"generic SafeNet reader", adapters.NewSession(nil, adapters.WithReaderName("SafeNet eToken 0")), piv.SlotKeyManagement, piv.AlgECCP256, 0, 0},
		{"unqualified slot", qualified, piv.SlotSignature, piv.AlgECCP256, 0, 0},
		{"unqualified RSA size", qualified, piv.SlotKeyManagement, piv.AlgRSA4096, 0, 0},
		{"vendor RSA-4096 id", qualified, piv.SlotKeyManagement, 0x30, 0, 0},
		{"unsupported PIN policy", qualified, piv.SlotKeyManagement, piv.AlgECCP256, piv.PinPolicyOnce, 0},
		{"unsupported touch policy", qualified, piv.SlotKeyManagement, piv.AlgECCP256, 0, piv.TouchPolicyAlways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := adapter.ValidateImportTarget(tc.session, tc.slot, tc.algorithm, tc.pin, tc.touch); !errors.Is(err, ErrImportTargetUnsupported) {
				t.Fatalf("ValidateImportTarget = %v", err)
			}
		})
	}
}

type importValidationCard struct {
	piv.Card
	begins int
}

func (c *importValidationCard) Begin() error {
	c.begins++
	return errors.New("unexpected transaction")
}

func TestFusionImportRejectsInvalidInputsBeforeTransaction(t *testing.T) {
	card := new(importValidationCard)
	session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(fusionImportTestReader))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		credentials []byte
		algorithm   byte
		key         crypto.PrivateKey
	}{
		{"missing management key", nil, piv.AlgAES128, key},
		{"short management key", make([]byte, 15), piv.AlgAES128, key},
		{"wrong management algorithm", make([]byte, 16), piv.Alg3DES, key},
		{"typed nil private key", make([]byte, 16), piv.AlgAES128, (*ecdsa.PrivateKey)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scoped := session.Clone(adapters.WithManagementCredentials(tc.algorithm, tc.credentials))
			err := NewAdapter().ImportKey(scoped, piv.SlotKeyManagement, piv.AlgECCP256, tc.key, 0, 0)
			var mutation *adapters.SlotMutationError
			if errors.As(err, &mutation) {
				t.Fatal("input failure reported a slot mutation")
			}
			requireSafeNetOutcome(t, err, piv.OperationImportKey, "validation", piv.NotSent)
			if card.begins != 0 {
				t.Fatal("invalid inputs started a card transaction")
			}
		})
	}
}

func TestFusionImportMetadataParsing(t *testing.T) {
	descriptor := iso7816.EncodeTLV(0xE2, []byte{0xA0, 0, 0x83, 1, 0x9D, 0x8A, 1, 0x03})
	metadata := append(bytes.Clone(descriptor), 0x80, 1, 0xFF, 0x9D, 1, 0x00)
	want := importSlotMetadata{slot: 0x9D, status: 0x03, algorithm: 0xFF, state: 0x00}
	if parsed, err := parseImportMetadata(metadata); err != nil || parsed != want {
		t.Fatalf("empty slot metadata = %+v, %v", parsed, err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"missing state", metadata[:len(metadata)-3]},
		{"empty slot reference", []byte{0x83, 0, 0x8A, 1, 3, 0x80, 1, 0xFF, 0x9D, 1, 0}},
		{"duplicated matching slot reference", append(bytes.Clone(metadata), 0x83, 1, 0x9D)},
		{"conflicting algorithm in a template", append(bytes.Clone(metadata), 0xE2, 5, 0xA1, 3, 0x80, 1, piv.AlgECCP256)},
		{"malformed recognized template", append(bytes.Clone(metadata), 0xE2, 3, 0xA1, 1, 0x9D)},
		{"missing state hidden in opaque field", append(bytes.Clone(metadata[:len(metadata)-3]), 0x8C, 3, 0x9D, 1, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseImportMetadata(tc.data); err == nil {
				t.Fatal("accepted ambiguous or incomplete import metadata")
			}
		})
	}
}

type nonstandardImportCurve struct {
	elliptic.Curve
	unused []byte
}

func TestFusionImportECValidationAndEncoding(t *testing.T) {
	session := adapters.NewSession(nil, adapters.WithReaderName(fusionImportTestReader))
	for _, tc := range []struct {
		algorithm         byte
		curve             elliptic.Curve
		width, mirrorSize int
	}{
		{piv.AlgECCP256, elliptic.P256(), 32, 77},
		{piv.AlgECCP384, elliptic.P384(), 48, 109},
	} {
		t.Run(tc.curve.Params().Name, func(t *testing.T) {
			scalar := make([]byte, tc.width)
			scalar[len(scalar)-1] = 2
			key, err := ecdsa.ParseRawPrivateKey(tc.curve, scalar)
			if err != nil {
				t.Fatal(err)
			}
			adapter := NewAdapter()
			if err := adapter.ValidateImportKey(session, piv.SlotKeyManagement, tc.algorithm, key, 0, 0); err != nil {
				t.Fatal(err)
			}
			for _, invalid := range []struct {
				name string
				edit func(*ecdsa.PrivateKey)
			}{
				{"curve wrapper", func(k *ecdsa.PrivateKey) { k.Curve = nonstandardImportCurve{Curve: k.Curve} }},
				{"missing field", func(k *ecdsa.PrivateKey) { k.X = nil }},
				{"point mismatch", func(k *ecdsa.PrivateKey) { k.D = big.NewInt(3) }},
				{"zero scalar", func(k *ecdsa.PrivateKey) { k.D = big.NewInt(0) }},
				{"unreduced scalar", func(k *ecdsa.PrivateKey) { k.D = k.Curve.Params().N }},
				{"oversized scalar", func(k *ecdsa.PrivateKey) { k.D = new(big.Int).Lsh(big.NewInt(1), uint(tc.width*8)) }},
			} {
				t.Run(invalid.name, func(t *testing.T) {
					corrupt := *key
					invalid.edit(&corrupt)
					if err := adapter.ValidateImportKey(session, piv.SlotKeyManagement, tc.algorithm, &corrupt, 0, 0); err == nil {
						t.Fatal("accepted an invalid EC key")
					}
				})
			}
			fresh, err := validatedImportKey(tc.algorithm, key)
			if err != nil || fresh == key || !key.Equal(fresh) {
				t.Fatalf("validated EC copy does not match the input: %v", err)
			}
			components, err := encodeImportComponents(tc.algorithm, fresh)
			if err != nil || len(components) != 8 {
				t.Fatalf("encode EC components: got %d, %v", len(components), err)
			}
			for i, tag := range []uint{0x81, 0x82, 0x83, 0x84, 0x85, 0x87, 0x86} {
				width := tc.width
				switch tag {
				case 0x84, 0x86:
					width = 2*tc.width + 1
				case 0x87:
					width = 2
				}
				requireImportComponent(t, components[i], tc.algorithm, 0x7F49, tag, width)
			}
			if data := requireImportComponent(t, components[7], tc.algorithm, 0x7F48, 0x90, tc.width); !bytes.Equal(data, scalar) {
				t.Fatal("wrong fixed-width EC scalar")
			}
			requireImportMirror(t, tc.algorithm, key.Public(), tc.mirrorSize)
		})
	}
}

func TestFusionImportRSAValidationAndEncoding(t *testing.T) {
	for _, tc := range []struct {
		name             string
		algorithm        byte
		bits, mirrorSize int
	}{
		{"RSA-2048", piv.AlgRSA2048, 2048, 279},
		{"RSA-3072", piv.AlgRSA3072, 3072, 407},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := rsa.GenerateKey(rand.Reader, tc.bits)
			if err != nil {
				t.Fatal(err)
			}
			expected := key.Precomputed
			stale := big.NewInt(1)
			key.Precomputed.Dp, key.Precomputed.Dq, key.Precomputed.Qinv = stale, stale, stale
			fresh, err := validatedImportKey(tc.algorithm, key)
			if err != nil || fresh == key {
				t.Fatalf("validate RSA copy: %v", err)
			}
			if key.Precomputed.Dp != stale || key.Precomputed.Dq != stale || key.Precomputed.Qinv != stale {
				t.Fatal("validation modified the caller's CRT values")
			}
			components, err := encodeImportComponents(tc.algorithm, fresh)
			if err != nil || len(components) != 7 {
				t.Fatalf("encode RSA components: got %d, %v", len(components), err)
			}
			half := tc.bits / 16
			values := []*big.Int{key.Primes[0], key.Primes[1], expected.Qinv, expected.Dp, expected.Dq}
			for i, want := range values {
				data := requireImportComponent(t, components[i], tc.algorithm, 0x7F48, uint(0x92+i), half)
				if new(big.Int).SetBytes(data).Cmp(want) != 0 {
					t.Fatalf("wrong private RSA component at index %d", i)
				}
			}
			if data := requireImportComponent(t, components[5], tc.algorithm, 0x7F49, 0x81, half*2); !bytes.Equal(data, key.N.Bytes()) {
				t.Fatal("wrong RSA modulus")
			}
			if data := requireImportComponent(t, components[6], tc.algorithm, 0x7F49, 0x82, 3); !bytes.Equal(data, []byte{1, 0, 1}) {
				t.Fatal("wrong RSA exponent")
			}
			requireImportMirror(t, tc.algorithm, key.Public(), tc.mirrorSize)
			if tc.algorithm == piv.AlgRSA3072 {
				if _, err := encodePublicObject(tc.algorithm, key.Public()); err == nil {
					t.Fatal("RSA-3072 import expanded generation mirror support")
				}
			}
			for _, invalid := range []struct {
				name string
				edit func(*rsa.PrivateKey)
			}{
				{"multiprime", func(k *rsa.PrivateKey) { k.Primes = []*big.Int{k.Primes[0], k.Primes[1], big.NewInt(3)} }},
				{"nil prime", func(k *rsa.PrivateKey) { k.Primes = []*big.Int{k.Primes[0], nil} }},
				{"wrong exponent", func(k *rsa.PrivateKey) { k.E = 3 }},
				{"small modulus", func(k *rsa.PrivateKey) { k.N = big.NewInt(3) }},
				{"inconsistent modulus", func(k *rsa.PrivateKey) { k.N = new(big.Int).Xor(k.N, big.NewInt(1)) }},
				{"inconsistent private exponent", func(k *rsa.PrivateKey) { k.D = big.NewInt(1) }},
			} {
				t.Run(invalid.name, func(t *testing.T) {
					corrupt := *key
					invalid.edit(&corrupt)
					if _, err := validatedImportKey(tc.algorithm, &corrupt); err == nil {
						t.Fatal("accepted an invalid RSA key")
					}
				})
			}
		})
	}
	for _, key := range []crypto.PrivateKey{nil, (*rsa.PrivateKey)(nil), (*ecdsa.PrivateKey)(nil), []byte{0}} {
		if _, err := validatedImportKey(piv.AlgRSA2048, key); err == nil {
			t.Fatalf("accepted invalid RSA key type %T", key)
		}
	}
}

func requireImportComponent(t *testing.T, component importComponent, algorithm byte, outerTag, tag uint, width int) []byte {
	t.Helper()
	outer, rest, err := iso7816.ParseTLV(component.value)
	if err != nil || len(rest) != 0 || outer.Tag != outerTag {
		t.Fatalf("wrong component container at %s: %v", component.stage, err)
	}
	fields, err := iso7816.ParseAllTLV(outer.Value)
	if err != nil || len(fields) != 2 || fields[0].Tag != 0x80 || !bytes.Equal(fields[0].Value, []byte{algorithm}) || fields[1].Tag != tag || len(fields[1].Value) != width {
		t.Fatalf("wrong component fields at %s: %v", component.stage, err)
	}
	return fields[1].Value
}

func requireImportMirror(t *testing.T, algorithm byte, public crypto.PublicKey, wantSize int) {
	t.Helper()
	object, err := encodePublicMirror(algorithm, public)
	if err != nil || len(object) != wantSize {
		t.Fatalf("encode canonical mirror: length %d, %v", len(object), err)
	}
	decoded, err := piv.ParsePublicKeyObject(object)
	if err != nil || !piv.PublicKeysEqual(public, decoded) {
		t.Fatalf("mirror does not store the public key: %v", err)
	}
}
