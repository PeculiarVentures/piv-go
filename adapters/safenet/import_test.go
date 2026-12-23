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
	"github.com/PeculiarVentures/piv-go/emulator"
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
		{"management slot", qualified, piv.SlotManagement, piv.AlgECCP256, 0, 0},
		{"below retired range", qualified, 0x81, piv.AlgECCP256, 0, 0},
		{"above retired range", qualified, 0x96, piv.AlgECCP256, 0, 0},
		{"above primary range", qualified, 0x9F, piv.AlgECCP256, 0, 0},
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

func TestFusionImportTargetMappings(t *testing.T) {
	adapter := NewAdapter()
	session := adapters.NewSession(nil, adapters.WithReaderName(fusionImportTestReader))
	for _, want := range []fusionImportTarget{
		{piv.SlotAuthentication, 0xFF900A, 0x5FC105, 0xFFF305},
		{piv.SlotSignature, 0xFF900C, 0x5FC10A, 0xFFF30A},
		{piv.SlotKeyManagement, 0xFF900D, 0x5FC10B, 0xFFF30B},
		{piv.SlotCardAuth, 0xFF900E, 0x5FC101, 0xFFF301},
		{0x82, 0xFF9010, 0x5FC10D, 0xFFF30E},
		{0x83, 0xFF9011, 0x5FC10E, 0xFFF327},
		{0x84, 0xFF9012, 0x5FC10F, 0xFFF310},
		{0x95, 0xFF9023, 0x5FC120, 0xFFF321},
	} {
		target, err := fusionImportTargetForSlot(want.slot)
		if err != nil || target != want {
			t.Fatalf("import target for slot %s = %+v, %v, want %+v", want.slot, target, err, want)
		}
	}
	seenTags := make(map[uint]piv.Slot)
	for slot := piv.Slot(0x82); slot <= 0x95; slot++ {
		if err := adapter.ValidateImportTarget(session, slot, piv.AlgECCP256, 0, 0); err != nil {
			t.Fatalf("validating retired slot %s: %v", slot, err)
		}
		target, err := fusionImportTargetForSlot(slot)
		if err != nil {
			t.Fatal(err)
		}
		for _, tag := range []uint{target.generationTag, target.standardTag, target.mirrorTag} {
			if previous, used := seenTags[tag]; used {
				t.Fatalf("import slots %s and %s share object tag %06X", previous, slot, tag)
			}
			seenTags[tag] = slot
		}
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

func TestFusionRetiredImportPublicObjectAbsence(t *testing.T) {
	target, err := fusionImportTargetForSlot(0x83)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		tag          uint
		continuation bool
		transportErr bool
		absent       bool
	}{
		{name: "direct standard", tag: target.standardTag, absent: true},
		{name: "direct mirror", tag: target.mirrorTag, absent: true},
		{name: "unrelated retired mirror", tag: 0xFFF30E},
		{name: "continued standard", tag: target.standardTag, continuation: true},
		{name: "continued mirror", tag: target.mirrorTag, continuation: true},
		{name: "transport with absence-like error", tag: target.mirrorTag, transportErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetResponse(0xCB, nil, iso7816.SwWrongData)
			if tc.continuation {
				card.SetResponse(0xCB, nil, 0x6101)
				card.SetResponse(0xC0, nil, iso7816.SwWrongData)
			}
			if tc.transportErr {
				card.RegisterINSHandler(0xCB, func(*emulator.Card, []byte) ([]byte, error) {
					return nil, iso7816.StatusError(iso7816.SwWrongData)
				})
			}
			client := piv.NewClient(card)
			err := target.checkPublicObject(client, tc.tag, "inspect retired object")
			if tc.absent {
				if err != nil {
					t.Fatalf("direct absence proof failed: %v", err)
				}
				if _, err := readPublicObject(client, tc.tag); !iso7816.IsStatus(err, iso7816.SwWrongData) {
					t.Fatalf("reader applied import-only absence rule: %v", err)
				}
			} else if !errors.Is(err, ErrImportSlotStateUnknown) {
				t.Fatalf("unproven retired object absence: %v", err)
			}
		})
	}
}

func TestFusionRetiredImportDoesNotExpandOtherMutations(t *testing.T) {
	card := new(importValidationCard)
	session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(fusionImportTestReader))
	adapter := NewAdapter()
	for _, slot := range []piv.Slot{0x82, 0x83, 0x95} {
		if err := adapter.PrepareGenerateKey(session, slot, piv.AlgECCP256); err == nil {
			t.Fatalf("preparing generation unexpectedly succeeded for slot %s", slot)
		}
		if err := adapter.DeleteKey(session, slot); err == nil {
			t.Fatalf("deleting a key unexpectedly succeeded for slot %s", slot)
		}
		if err := adapter.DeleteCertificate(session, slot); err == nil {
			t.Fatalf("deleting a certificate unexpectedly succeeded for slot %s", slot)
		}
	}
	if card.begins != 0 {
		t.Fatalf("other mutations attempted %d transactions", card.begins)
	}
}

func TestFusionReadRetiredImportedPublicKey(t *testing.T) {
	const slot = piv.Slot(0x83)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	object, err := encodePublicMirror(piv.AlgECCP256, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	card := emulator.NewCard()
	card.RegisterHandler(func(raw []byte) bool { return isReadObject(raw, 0x5FC10E) }, func(*emulator.Card, []byte) ([]byte, error) {
		return emulator.BuildSuccessResponse(object), nil
	})
	session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(fusionImportTestReader))
	pub, err := NewAdapter().ReadPublicKey(session, slot)
	if err != nil || !piv.PublicKeysEqual(pub, key.Public()) || len(card.TransmittedCommands) != 1 {
		t.Fatalf("read of retired slot %s public key: %v", slot, err)
	}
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
