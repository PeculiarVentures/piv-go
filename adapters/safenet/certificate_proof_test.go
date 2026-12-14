package safenet

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetSharedCertificateDeletionVerifiesAbsenceFromOriginalRead(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	label := "eToken Fusion NFC PIV"
	identity := iso7816.EncodeTLV(0x53, append([]byte{0x80, 0, 0x11, 1, byte(len(label))}, label...))
	endFailure := errors.New("test End failure")
	for _, tc := range []struct {
		name         string
		reply        []byte
		transmitErr  error
		continuation uint16
		opaque       bool
		want         piv.Outcome
	}{
		{"direct 6A80", emulator.BuildResponse(nil, 0x6A80), nil, 0, false, piv.Applied},
		{"direct 6A82", emulator.BuildResponse(nil, 0x6A82), nil, 0, false, piv.Applied},
		{"direct 6A88", emulator.BuildResponse(nil, 0x6A88), nil, 0, false, piv.Applied},
		{"valid empty object", emulator.BuildSuccessResponse([]byte{0x53, 0}), nil, 0, false, piv.Applied},
		{"opaque absence status", emulator.BuildResponse(nil, 0x6A82), nil, 0, true, piv.Unknown},
		{"opaque empty object", emulator.BuildSuccessResponse([]byte{0x53, 0}), nil, 0, true, piv.Unknown},
		{"continued 6A80", emulator.BuildResponse(nil, 0x6101), nil, 0x6A80, false, piv.Unknown},
		{"continued 6A82", emulator.BuildResponse(nil, 0x6101), nil, 0x6A82, false, piv.Unknown},
		{"continued 6A88", emulator.BuildResponse(nil, 0x6101), nil, 0x6A88, false, piv.Unknown},
		{"transport with 6A82", nil, fmt.Errorf("read interrupted: %w", iso7816.StatusError(0x6A82)), 0, false, piv.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := map[uint][]byte{standard: buildCertificateObject(der), 0x5FFF12: identity}
			var fail uint
			card, _, writes := safeNetCertificateMutationCardWithAliases(t, state, &fail, map[uint]uint{mirror: standard})
			direct := true
			transport := &mutationFaultCard{Card: card, endErr: endFailure, direct: func() bool { return direct }}
			replies := 0
			transport.intercept = func(raw []byte) ([]byte, error, bool) {
				direct = true
				if raw[1] == 0xC0 {
					replies++
					return emulator.BuildResponse(nil, tc.continuation), nil, true
				}
				if len(*writes) != 0 && isReadObject(raw, standard) {
					direct = !tc.opaque
					return tc.reply, tc.transmitErr, true
				}
				return nil, nil, false
			}
			session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			_, err := NewAdapter().ApplyCertificateChange(session, slot, nil)
			stage := "end"
			callbackSucceeded := tc.continuation == 0 && tc.transmitErr == nil
			if !callbackSucceeded {
				stage = "verify shared certificate object"
			}
			result := requireSafeNetOutcome(t, err, piv.OperationDeleteCertificate, stage, tc.want)
			var end *piv.TransactionEndError
			if !errors.Is(result, endFailure) || !errors.As(result, &end) || end.CallbackSucceeded != callbackSucceeded {
				t.Fatalf("missing cleanup evidence: %v", result)
			}
			if tc.continuation != 0 && (replies != 1 || !errors.Is(end.CallbackError, iso7816.StatusError(tc.continuation))) {
				t.Fatalf("GET RESPONSE cause was lost: %v", result)
			}
			if tc.transmitErr != nil && !errors.Is(end.CallbackError, tc.transmitErr) {
				t.Fatalf("transport error was lost: %v", result)
			}
		})
	}
}

func TestSafeNetDeletionPreflightStopsOnUnqualifiedAbsence(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	der := mustCreateSafeNetTestCertificate(t)
	for _, id := range []string{piv.OperationDeleteCertificate, "delete-key"} {
		for _, continuation := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/continued=%v", id, continuation), func(t *testing.T) {
				stored := buildCertificateObject(der)
				state := map[uint][]byte{standard: stored}
				var fail uint
				card, _, writes := safeNetCertificateMutationCard(t, state, &fail)
				transportErr := fmt.Errorf("read interrupted: %w", iso7816.StatusError(0x6A82))
				var cause error = transportErr
				transport := &mutationFaultCard{Card: card}
				transport.intercept = func(raw []byte) ([]byte, error, bool) {
					if raw[1] == 0xC0 {
						return emulator.BuildResponse(nil, 0x6A80), nil, true
					}
					if isReadObject(raw, standard) {
						if continuation {
							return emulator.BuildResponse(nil, 0x6101), nil, true
						}
						return nil, transportErr, true
					}
					return nil, nil, false
				}
				if continuation {
					cause = iso7816.StatusError(0x6A80)
				}
				a := NewAdapter()
				session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
				remove := a.DeleteCertificate
				if id == "delete-key" {
					remove = a.DeleteKey
				}
				result := requireSafeNetOutcome(t, remove(session, slot), id, "inspect slot", piv.NotSent)
				if !errors.Is(result, cause) || len(*writes) != 0 || !bytes.Equal(state[standard], stored) {
					t.Fatalf("preflight changed public storage or lost the reason for stopping: %v", result)
				}
				requireNoSafeNetCertificateWrite(t, card)
			})
		}
	}
}

func TestSafeNetDistinctCertificateDeletionPreservesReadbackCause(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	stored := buildCertificateObject(mustCreateSafeNetTestCertificate(t))
	state := map[uint][]byte{standard: stored}
	var fail uint
	card, _, writes := safeNetCertificateMutationCard(t, state, &fail)
	endFailure := errors.New("test End failure")
	transport := &mutationFaultCard{Card: card, endErr: endFailure}
	transport.intercept = func(raw []byte) ([]byte, error, bool) {
		if raw[1] == 0xC0 {
			return emulator.BuildResponse(nil, 0x6A80), nil, true
		}
		if len(*writes) != 0 && isReadObject(raw, standard) {
			return emulator.BuildResponse(nil, 0x6101), nil, true
		}
		return nil, nil, false
	}
	session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	result := requireSafeNetOutcome(t, NewAdapter().DeleteCertificate(session, slot), piv.OperationDeleteCertificate, "inspect standard object after key preservation", piv.Unknown)
	if !errors.Is(result, iso7816.StatusError(0x6A80)) || !errors.Is(result, endFailure) {
		t.Fatalf("missing readback or End failure: %v", result)
	}
	if len(*writes) != 1 || (*writes)[0] != mirror || !bytes.Equal(state[standard], stored) {
		t.Fatal("the standard certificate was cleared after failed verification")
	}
}

func isReadObject(raw []byte, expected uint) bool {
	if raw[1] != 0xCB {
		return false
	}
	tag, err := dataTagFromGetDataCommand(raw)
	return err == nil && tag == expected
}

func TestSafeNetIndependentCertificateMigrationRequiresMirrorWriteEvidence(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	key, err := piv.CertificatePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	template, err := encodePublicObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	endFailure := errors.New("end certificate migration")
	for _, tc := range []struct {
		name    string
		opaque  bool
		outcome piv.Outcome
	}{
		{"unattested mirror write", true, piv.Unknown},
		{"attested mirror write", false, piv.Applied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := map[uint][]byte{standard: template}
			var fail uint
			card, _, _ := safeNetCertificateMutationCard(t, state, &fail)
			direct, mirrorWriteSeen := true, false
			transport := &mutationFaultCard{Card: card, endErr: endFailure, direct: func() bool { return direct }}
			transport.intercept = func(raw []byte) ([]byte, error, bool) {
				direct = true
				if !mirrorWriteSeen && isPutDataCommand(raw) {
					tag, _, err := decodeSafeNetPutDataCommand(raw)
					if err != nil {
						t.Fatal(err)
					}
					if tag == mirror {
						mirrorWriteSeen = true
						if tc.opaque {
							direct = false
							return emulator.BuildSuccessResponse(nil), nil, true
						}
					}
				}
				return nil, nil, false
			}
			session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			result := requireSafeNetOutcome(t, NewAdapter().PutCertificate(session, slot, der), piv.OperationPutCertificate, "end", tc.outcome)
			if !errors.Is(result, endFailure) || !mirrorWriteSeen ||
				!bytes.Equal(state[standard], buildCertificateObject(der)) || bytes.Equal(state[mirror], template) == tc.opaque {
				t.Fatalf("unexpected certificate migration state: %v", result)
			}
		})
	}
}
