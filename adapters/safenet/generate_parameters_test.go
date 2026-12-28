package safenet

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestValidateGenerationAlgorithm(t *testing.T) {
	adapter := NewAdapter()
	if !adapter.SupportsGenerationAlgorithm(piv.AlgRSA1024) {
		t.Fatal("session-specific policy changed adapter-wide RSA-1024 support")
	}
	for _, tc := range []struct {
		name, reader string
		algorithm    byte
		wantFusion   bool
		wantError    string
	}{
		{name: "Fusion RSA-1024", reader: "SafeNet eToken Fusion", algorithm: piv.AlgRSA1024, wantFusion: true, wantError: "Use P-256 or P-384"},
		{name: "virtual Fusion RSA-1024", reader: "Virtual SAFENET\t Fusion 0", algorithm: piv.AlgRSA1024, wantFusion: true, wantError: "Use P-256 or P-384"},
		{name: "Fusion RSA-2048", reader: "SafeNet eToken Fusion", algorithm: piv.AlgRSA2048},
		{name: "Fusion P-256", reader: "SafeNet eToken Fusion", algorithm: piv.AlgECCP256},
		{name: "Fusion P-384", reader: "SafeNet eToken Fusion", algorithm: piv.AlgECCP384},
		{name: "Fusion unknown algorithm", reader: "SafeNet eToken Fusion", algorithm: 0xFF, wantError: "unsupported SafeNet generation algorithm FF"},
		{name: "other SafeNet", reader: "SafeNet eToken 5300", algorithm: piv.AlgRSA1024},
		{name: "unrecognized reader", reader: "SafeNet eToken FusionX", algorithm: piv.AlgRSA1024},
		{name: "unnamed reader", algorithm: piv.AlgRSA1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := &adapters.Session{ReaderName: tc.reader}
			err := adapter.ValidateGenerationAlgorithm(session, tc.algorithm)
			if errors.Is(err, ErrFusionRSA1024GenerationUnsupported) != tc.wantFusion ||
				(tc.wantError == "" && err != nil) ||
				(tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError))) {
				t.Fatalf("ValidateGenerationAlgorithm returned %v, want %q (Fusion policy=%t)", err, tc.wantError, tc.wantFusion)
			}
		})
	}
}

func TestGenerateKeyLoadsSafeNetCurveParametersBeforeClearing(t *testing.T) {
	const fusion = "SafeNet eToken Fusion"
	p384 := internalutil.SafeNetP384Parameters()
	p256 := internalutil.SafeNetP256Parameters()
	for _, tc := range []struct {
		name          string
		reader        string
		slot          piv.Slot
		algorithm     byte
		curve         elliptic.Curve
		generationTag uint
		parameters    []iso7816.TLV
	}{
		{"Fusion P-384 9A", fusion, piv.SlotAuthentication, piv.AlgECCP384, elliptic.P384(), 0xFF900A, p384},
		{"Fusion P-384 9D", fusion, piv.SlotKeyManagement, piv.AlgECCP384, elliptic.P384(), 0xFF900D, p384},
		{"Fusion P-384 9E", fusion, piv.SlotCardAuth, piv.AlgECCP384, elliptic.P384(), 0xFF900E, p384},
		{"non-Fusion P-384", "SafeNet eToken 5300", piv.SlotAuthentication, piv.AlgECCP384, elliptic.P384(), 0, nil},
		{"unnamed SafeNet P-256", "", piv.SlotAuthentication, piv.AlgECCP256, elliptic.P256(), 0xFF900A, p256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantKey := &ecdsa.PublicKey{Curve: tc.curve, X: tc.curve.Params().Gx, Y: tc.curve.Params().Gy}
			point := internalutil.MustEncodeUncompressedPoint(tc.curve, wantKey.X, wantKey.Y)
			publicObject, err := encodePublicObject(tc.algorithm, wantKey)
			if err != nil {
				t.Fatal(err)
			}
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.SetSuccessResponse(0xDB, nil)
			card.EnqueueResponse(0xCB, []byte("v4.00"), iso7816.SwSuccess)
			card.EnqueueResponse(0xCB, nil, iso7816.SwSuccess)
			card.EnqueueResponse(0xCB, []byte{0x8A, 1, 5, 0x80, 1, tc.algorithm, 0x9D, 1, 0x55}, iso7816.SwSuccess)
			card.EnqueueResponse(0xCB, publicObject, iso7816.SwSuccess)
			card.SetSuccessResponse(0x47, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
			enqueueManagementAuthenticate(card)
			session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(tc.reader),
				adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			key, err := NewAdapter().GenerateKey(session, tc.slot, tc.algorithm, 0, 0)
			if err != nil || !publicKeysEqual(wantKey, key) {
				t.Fatalf("GenerateKey returned %v, %v", key, err)
			}

			mirrorTag, _ := mirrorObjectTag(tc.slot)
			certificateTag, _ := piv.ObjectIDForSlot(tc.slot)
			put := func(tag uint, value []byte) []byte {
				return append(iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(tag)), value...)
			}
			var want [][]byte
			for _, parameter := range tc.parameters {
				fields := append([]byte{0x80, 1, tc.algorithm}, iso7816.EncodeTLV(parameter.Tag, parameter.Value)...)
				want = append(want, put(tc.generationTag, iso7816.EncodeTLV(0x7F49, fields)))
			}
			clear := iso7816.EncodeTLV(0x53, nil)
			want = append(want, put(mirrorTag, clear), put(certificateTag, clear), put(mirrorTag, publicObject))

			writes := 0
			generated := false
			for _, raw := range card.TransmittedCommands {
				switch raw[1] {
				case 0xDB:
					command, err := iso7816.ParseCommand(raw)
					if err != nil {
						t.Fatal(err)
					}
					if writes >= len(want) || !bytes.Equal(command.Data, want[writes]) {
						t.Fatalf("unexpected PUT DATA %d: %X", writes+1, command.Data)
					}
					writes++
				case 0x47:
					if generated || writes != len(tc.parameters)+2 {
						t.Fatalf("unexpected GENERATE after %d PUT DATA commands", writes)
					}
					generated = true
				}
			}
			if !generated || writes != len(want) {
				t.Fatalf("GENERATE seen = %t, PUT DATA commands = %d, want %d", generated, writes, len(want))
			}
		})
	}
}

func TestGenerateKeyStopsAfterRejectedFusionP384Parameters(t *testing.T) {
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	card.SetSuccessResponse(0xCB, nil)
	card.EnqueueResponse(0xDB, nil, iso7816.SwSuccess)
	card.EnqueueResponse(0xDB, nil, iso7816.SwSecurityNotSatisfied)
	enqueueManagementAuthenticate(card)
	session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName("SafeNet eToken Fusion"),
		adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))

	key, err := NewAdapter().GenerateKey(session, piv.SlotAuthentication, piv.AlgECCP384, 0, 0)
	var mutation *adapters.SlotMutationError
	if key != nil || !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) ||
		!errors.As(err, &mutation) || mutation.Stage != "load ECC parameters" || mutation.PrivateKeyMayHaveChanged {
		t.Fatalf("unexpected failure after partial parameter setup: key = %v, error = %v", key, err)
	}
	writes := 0
	for _, command := range card.TransmittedCommands {
		switch command[1] {
		case 0xDB:
			writes++
		case 0x47:
			t.Fatal("failed parameter setup reached GENERATE")
		}
	}
	if writes != 2 {
		t.Fatalf("PUT DATA commands = %d, want stop after second parameter", writes)
	}
}
