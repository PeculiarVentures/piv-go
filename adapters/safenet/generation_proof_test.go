package safenet

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetGenerationMetadataFields(t *testing.T) {
	fields := []byte{0x8A, 1, 5, 0x80, 1, piv.AlgECCP256, 0x9D, 1, 0x55}
	envelope := func(inner []byte) []byte { return iso7816.EncodeTLV(0xE2, inner) }
	for _, tc := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"flat", fields, true},
		{"compact envelope", envelope(fields), true},
		{"verbose template", envelope(iso7816.EncodeTLV(0xA1, fields)), true},
		{"opaque auxiliary TLV", envelope(append(iso7816.EncodeTLV(0x8C, []byte{0x9D}), fields...)), true},
		{"same status twice", envelope(append(bytes.Clone(fields), 0x8A, 1, 5)), false},
		{"conflicting state", envelope(append(bytes.Clone(fields), 0x9D, 1, 0)), false},
		{"conflicting algorithm across templates", envelope(append(bytes.Clone(fields), iso7816.EncodeTLV(0xA1, []byte{0x80, 1, piv.AlgRSA2048})...)), false},
		{"nested state in opaque data", envelope(append(bytes.Clone(fields[:6]), iso7816.EncodeTLV(0x8C, fields[6:])...)), false},
		{"nested state would mask direct contradiction", envelope(append(append(bytes.Clone(fields[:6]), iso7816.EncodeTLV(0x8C, fields[6:])...), 0x9D, 1, 0)), false},
		{"fields in access rules", envelope(iso7816.EncodeTLV(0xA0, iso7816.EncodeTLV(0xA1, fields))), false},
		{"status with extra byte", envelope(append([]byte{0x8A, 2, 5, 0}, fields[3:]...)), false},
		{"empty algorithm", envelope([]byte{0x8A, 1, 5, 0x80, 0, 0x9D, 1, 0x55}), false},
		{"state with truncated value", envelope(append(bytes.Clone(fields[:6]), 0x9D, 2, 0x55)), false},
		{"malformed recognized template", envelope(append(bytes.Clone(fields), 0xA1, 1, 0x9D)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyGenerationMetadata(tc.data, piv.AlgECCP256); (err == nil) != tc.valid {
				t.Fatalf("verify metadata %X: %v, want valid = %t", tc.data, err, tc.valid)
			}
		})
	}
}

func TestSafeNetGenerationEndErrorRequiresQualifiedReadback(t *testing.T) {
	const slot = piv.SlotSignature
	mirror, _ := mirrorObjectTag(slot)
	fields := []byte{0x8A, 1, 5, 0x80, 1, piv.AlgECCP256, 0x9D, 1, 0x55}
	endFailure := errors.New("end generation")
	for _, tc := range []struct {
		name                          string
		opaqueMetadata, opaqueMirror  bool
		continued, opaqueContinuation bool
		duplicate, cleanEnd           bool
		want                          piv.Outcome
	}{
		{name: "contradictory metadata", duplicate: true, want: piv.Unknown},
		{name: "opaque metadata", opaqueMetadata: true, want: piv.Unknown},
		{name: "opaque mirror", opaqueMirror: true, want: piv.Unknown},
		{name: "opaque continuation", continued: true, opaqueContinuation: true, want: piv.Unknown},
		{name: "attested continuation", continued: true, want: piv.Applied},
		{name: "opaque reads with successful end", opaqueMetadata: true, opaqueMirror: true, cleanEnd: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			metadata := iso7816.EncodeTLV(0xE2, fields)
			if tc.duplicate {
				metadata = iso7816.EncodeTLV(0xE2, append(bytes.Clone(fields), 0x9D, 1, 0))
			}
			direct, generated := true, false
			metadataReads, mirrorReads, continuations := 0, 0, 0
			transport := &mutationFaultCard{Card: NewGenerateKeyEmulatorCard(slot), direct: func() bool { return direct }}
			if !tc.cleanEnd {
				transport.endErr = endFailure
			}
			transport.intercept = func(raw []byte) ([]byte, error, bool) {
				direct = true
				switch {
				case raw[1] == 0x47:
					generated = true
				case generated && raw[0] == 0x81 && raw[1] == 0xCB:
					metadataReads++
					direct = !tc.opaqueMetadata
					if tc.continued {
						return emulator.BuildResponse(metadata[:3], 0x6100|uint16(len(metadata)-3)), nil, true
					}
					return emulator.BuildSuccessResponse(metadata), nil, true
				case tc.continued && raw[1] == 0xC0:
					continuations++
					direct = !tc.opaqueContinuation
					return emulator.BuildSuccessResponse(metadata[3:]), nil, true
				case generated && isReadObject(raw, mirror):
					mirrorReads++
					direct = !tc.opaqueMirror
				}
				return nil, nil, false
			}
			session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			key, err := NewAdapter().GenerateKey(session, slot, piv.AlgECCP256, 0, 0)
			if key == nil || metadataReads != 1 || mirrorReads > 1 || (mirrorReads == 0) != tc.duplicate ||
				continuations > 1 || (continuations != 0) != tc.continued {
				t.Fatalf("key=%T, metadata=%d, mirror=%d, continuations=%d, err=%v", key, metadataReads, mirrorReads, continuations, err)
			}
			if tc.cleanEnd {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			stage := "end"
			if tc.duplicate {
				stage = "verify generation metadata"
			}
			result := requireSafeNetOutcome(t, err, piv.OperationGenerateKey, stage, tc.want)
			var end *piv.TransactionEndError
			if !errors.Is(result, endFailure) || !errors.As(result, &end) || end.CallbackSucceeded == tc.duplicate {
				t.Fatalf("unexpected generation cleanup result: %v", result)
			}
		})
	}
}
