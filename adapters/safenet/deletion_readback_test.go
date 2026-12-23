package safenet

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionSlotDeletionVerifiesRejectedPublicClear(t *testing.T) {
	certificate := buildCertificateObject(mustCreateSafeNetTestCertificate(t))
	endFailure := errors.New("end test deletion")
	for _, slot := range []piv.Slot{piv.SlotSignature, 0x83} {
		target, err := fusionSlotForSlot(slot)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name                         string
			mirrorStatus, wantStatus     uint16
			mirrorReadback               []byte
			keepMirror, rejectGeneration bool
			transportFailure             bool
			stage                        string
			writeCount, readbackCount    int
		}{
			{name: "shared object already cleared", mirrorStatus: 0x6a82, stage: "end", writeCount: 4, readbackCount: 1},
			{name: "wrong data then exact empty object", mirrorStatus: 0x6a80, mirrorReadback: emulator.BuildSuccessResponse([]byte{0x53, 0}), stage: "end", writeCount: 4, readbackCount: 1},
			{name: "referenced data not found", mirrorStatus: 0x6a88, stage: "end", writeCount: 4, readbackCount: 1},
			{name: "mirror still populated", mirrorStatus: 0x6a82, wantStatus: 0x6a82, keepMirror: true, stage: "verify cleared object", writeCount: 2, readbackCount: 1},
			{name: "read continuation rejected", mirrorStatus: 0x6a82, wantStatus: 0x6a88, mirrorReadback: emulator.BuildResponse(nil, 0x6101), stage: "verify cleared object", writeCount: 2, readbackCount: 1},
			{name: "write continuation rejected", mirrorStatus: 0x6101, wantStatus: 0x6a88, stage: "clear mirror public object", writeCount: 2},
			{name: "transport error reports absence", mirrorStatus: 0x6a82, wantStatus: 0x6a82, transportFailure: true, stage: "clear mirror public object", writeCount: 2},
			{name: "security status rejected", mirrorStatus: 0x6982, wantStatus: 0x6982, stage: "clear mirror public object", writeCount: 2},
			{name: "generation clear rejected", mirrorStatus: 0x9000, wantStatus: 0x6a82, rejectGeneration: true, stage: "clear private key", writeCount: 3},
		} {
			t.Run(slot.String()+"/"+tc.name, func(t *testing.T) {
				card := emulator.NewCard()
				card.SetSuccessResponse(0xa4, nil)
				card.SetResponse(0xcb, nil, iso7816.SwFileNotFound)
				card.SetResponse(0xc0, nil, iso7816.SwReferencedDataNotFound)
				card.RegisterPrefixHandler(adminVersionCommand().Bytes(), func(_ *emulator.Card, _ []byte) ([]byte, error) {
					return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0xDF30, []byte("v4.00"))), nil
				})
				enqueueManagementAuthenticate(card)
				storage := &safeNetScenarioEmulator{objects: map[uint][]byte{target.standardTag: certificate, target.mirrorTag: certificate}}
				var writes []uint
				var clearMirrorAt, readbacks int
				generationCleared := false
				card.RegisterHandler(isGetDataCommand, func(card *emulator.Card, raw []byte) ([]byte, error) {
					if isReadObject(raw, target.mirrorTag) && clearMirrorAt != 0 && len(writes) == 2 {
						readbacks++
						if len(card.TransmittedCommands) != clearMirrorAt+1 {
							t.Fatal("mirror absence was not checked immediately")
						}
						if tc.mirrorReadback != nil {
							return tc.mirrorReadback, nil
						}
					}
					return storage.handleGetData(card, raw)
				})
				metadata := iso7816.Command{Cla: 0x81, Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x4d, iso7816.EncodeTag(target.generationTag)), Le: 256}
				card.RegisterPrefixHandler(metadata.Bytes(), func(_ *emulator.Card, _ []byte) ([]byte, error) {
					if generationCleared {
						return emulator.BuildSuccessResponse([]byte{0x83, 1, byte(slot), 0x8a, 1, 3, 0x80, 1, 0xff, 0x9d, 1, 0}), nil
					}
					return emulator.BuildSuccessResponse([]byte{0x83, 1, byte(slot), 0x8a, 1, 5, 0x80, 1, piv.AlgECCP256, 0x9d, 1, 0xaa}), nil
				})
				card.RegisterHandler(isPutDataCommand, func(card *emulator.Card, raw []byte) ([]byte, error) {
					tag, value, err := decodeSafeNetPutDataCommand(raw)
					if err != nil {
						return nil, err
					}
					writes = append(writes, tag)
					switch tag {
					case target.standardTag:
						delete(storage.objects, target.standardTag)
						if !tc.keepMirror {
							delete(storage.objects, target.mirrorTag)
						}
					case target.mirrorTag:
						clearMirrorAt = len(card.TransmittedCommands)
						if tc.transportFailure {
							return nil, iso7816.StatusError(tc.mirrorStatus)
						}
						return emulator.BuildResponse(nil, tc.mirrorStatus), nil
					case target.generationTag:
						if tc.rejectGeneration {
							return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
						}
						generationCleared = bytes.Equal(value, []byte{0x7f, 0x49, 0})
					}
					return emulator.BuildSuccessResponse(nil), nil
				})
				transport := &mutationFaultCard{Card: card}
				if tc.stage == "end" {
					transport.endErr = endFailure
				}
				session := adapters.NewSession(piv.NewClient(transport), adapters.WithReaderName("SafeNet eToken Fusion"),
					adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
				adapter := NewAdapter()
				remove, operationID := adapter.DeleteKeyWithResult, piv.OperationDeleteKey
				if piv.IsRetiredSlot(slot) {
					remove, operationID = adapter.ResetSlotWithResult, piv.OperationResetSlot
				}
				result, err := remove(session, slot)
				if tc.stage == "end" {
					requireSafeNetOutcome(t, err, operationID, tc.stage, piv.Applied)
					if !errors.Is(err, endFailure) || result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
						t.Fatalf("confirmed deletion = %+v, %v", result, err)
					}
				} else {
					requireSafeNetOutcome(t, err, operationID, tc.stage, piv.Unknown)
					if result.Changed() || !errors.Is(err, iso7816.StatusError(tc.wantStatus)) {
						t.Fatalf("failed deletion = %+v, %v", result, err)
					}
					if tc.readbackCount != 0 && !errors.Is(err, iso7816.StatusError(tc.mirrorStatus)) {
						t.Fatalf("readback failure lost original clear rejection: %v", err)
					}
				}
				wantWrites := []uint{target.standardTag, target.mirrorTag, target.generationTag, target.generationTag}
				if !slices.Equal(writes, wantWrites[:tc.writeCount]) || readbacks != tc.readbackCount {
					t.Fatalf("writes = %X, mirror readbacks = %d", writes, readbacks)
				}
			})
		}
	}
}
