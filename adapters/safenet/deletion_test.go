package safenet

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetFusionSlotDeletionAcrossReconnect(t *testing.T) {
	const slot = piv.SlotSignature
	const otherSlot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	generation, _ := generationObjectTag(slot)
	otherStandard, _ := piv.ObjectIDForSlot(otherSlot)
	otherMirror, _ := mirrorObjectTag(otherSlot)
	for _, tc := range []struct {
		name      string
		remove    func(*Adapter, *adapters.Session, piv.Slot) (adapters.KeyDeletionResult, error)
		interrupt bool
	}{
		{"delete key", (*Adapter).DeleteKeyWithResult, true},
		{"reset slot", (*Adapter).ResetSlotWithResult, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			certTemplate := &x509.Certificate{SerialNumber: big.NewInt(31)}
			der, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, &privateKey.PublicKey, privateKey)
			if err != nil {
				t.Fatal(err)
			}
			certificate := buildCertificateObject(der)
			storage := &safeNetScenarioEmulator{objects: map[uint][]byte{
				standard: certificate, mirror: certificate, otherStandard: certificate, otherMirror: certificate,
			}}
			private := map[piv.Slot]*ecdsa.PrivateKey{slot: privateKey, otherSlot: privateKey}
			generationPublicPresent := true
			card := NewDeleteKeyEmulatorCard()
			card.RegisterHandler(isGetDataCommand, storage.handleGetData)
			card.RegisterINSHandler(0x87, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				cmd, err := iso7816.ParseCommand(raw)
				if err != nil {
					return nil, err
				}
				signingKey := private[piv.Slot(cmd.P2)]
				if cmd.P2 == byte(piv.SlotManagement) {
					return nil, emulator.ErrUnhandled
				}
				if signingKey == nil {
					return emulator.BuildResponse(nil, iso7816.SwReferencedDataNotFound), nil
				}
				request, _, err := iso7816.ParseTLV(cmd.Data)
				if err != nil {
					return nil, err
				}
				fields, err := iso7816.ParseAllTLV(request.Value)
				if err != nil {
					return nil, err
				}
				input := iso7816.FindTag(fields, 0x81)
				if input == nil {
					t.Fatal("sign request has no digest")
				}
				sig, err := ecdsa.SignASN1(rand.Reader, signingKey, input.Value)
				if err != nil {
					return nil, err
				}
				return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, sig))), nil
			})
			var writes []uint
			failGenerationPublic := tc.interrupt
			card.RegisterHandler(isPutDataCommand, func(card *emulator.Card, raw []byte) ([]byte, error) {
				if !card.InTransaction {
					t.Fatal("unscoped slot write")
				}
				tag, data, err := decodeSafeNetPutDataCommand(raw)
				if err != nil {
					return nil, err
				}
				writes = append(writes, tag)
				if tag != generation {
					return storage.handlePutData(card, raw)
				}
				switch {
				case bytes.Equal(data, iso7816.EncodeTLV(0x7F48, nil)):
					delete(private, slot)
				case bytes.Equal(data, iso7816.EncodeTLV(0x7F49, nil)):
					if failGenerationPublic {
						failGenerationPublic = false
						return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil
					}
					generationPublicPresent = false
				default:
					t.Fatalf("unexpected generation payload %X", data)
				}
				return emulator.BuildSuccessResponse(nil), nil
			})
			a := NewAdapter()
			reconnect := func() *adapters.Session {
				return adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			}
			digest := sha256.Sum256([]byte("SafeNet Fusion slot deletion"))
			requireSignature := func(slot piv.Slot) {
				t.Helper()
				sig, err := reconnect().Client.SignECDSA(piv.AlgECCP256, slot, &privateKey.PublicKey, digest[:])
				if err != nil || !ecdsa.VerifyASN1(&privateKey.PublicKey, digest[:], sig) {
					t.Fatalf("sign %s: %X, %v", slot, sig, err)
				}
			}
			requireSignature(slot)
			plan, err := a.PlanKeyDeletion(reconnect(), slot)
			if err != nil || plan.Strategy != adapters.KeyDeletionVendorReset || plan.PrivateKeyState != adapters.SlotStateUnknown || len(writes) != 0 {
				t.Fatalf("preview = %+v, %v, writes = %X", plan, err, writes)
			}
			first, err := tc.remove(a, reconnect(), slot)
			if tc.interrupt {
				var partial *adapters.SlotMutationError
				if first.Changed() || !errors.As(err, &partial) || partial.Stage != "clear generation public object" || !partial.PrivateKeyMayHaveChanged {
					t.Fatalf("partial delete = %+v, %v", first, err)
				}
			} else if err != nil || first.Outcome != adapters.KeyDeletionPhysical || first.PrivateKeyState != adapters.SlotStateAbsent {
				t.Fatalf("delete = %+v, %v", first, err)
			}
			if !slices.Equal(writes, []uint{standard, mirror, generation, generation}) {
				t.Fatalf("initial writes = %X", writes)
			}
			if _, err := reconnect().Client.SignECDSA(piv.AlgECCP256, slot, &privateKey.PublicKey, digest[:]); !iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) {
				t.Fatalf("deleted key can still sign: %v", err)
			}
			requireSignature(otherSlot)
			if _, err := a.ReadCertificate(reconnect(), slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("deleted cert remains readable: %v", err)
			}
			if _, err := a.ReadPublicKey(reconnect(), slot); !errors.Is(err, piv.ErrPublicKeyNotFound) {
				t.Fatalf("deleted public key remains readable: %v", err)
			}
			if !bytes.Equal(storage.objects[otherStandard], certificate) || !bytes.Equal(storage.objects[otherMirror], certificate) {
				t.Fatal("deletion changed another slot")
			}
			enqueueManagementAuthenticate(card)
			writes = nil
			repeat, err := tc.remove(a, reconnect(), slot)
			if err != nil || repeat.Outcome != adapters.KeyDeletionPhysical || generationPublicPresent || !slices.Equal(writes, []uint{generation, generation}) {
				t.Fatalf("repeat = %+v, %v, generation public present = %t, writes = %X", repeat, err, generationPublicPresent, writes)
			}
			for _, raw := range card.TransmittedCommands {
				if raw[1] == 0x47 || raw[1] == 0xFB {
					t.Fatalf("explicit removal issued generation or token reset: %X", raw)
				}
			}
		})
	}
}

func TestSafeNetKeyDeletionPlanCannotApplyToAnotherSlot(t *testing.T) {
	card := NewDeleteKeyEmulatorCard()
	session := adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	a := NewAdapter()
	plan, err := a.PlanKeyDeletion(session, piv.SlotSignature)
	if err != nil || plan.Slot != piv.SlotSignature || plan.Strategy != adapters.KeyDeletionVendorReset {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	card.TransmittedCommands = nil
	result, err := a.ApplyPlannedKeyDeletion(session, piv.SlotAuthentication, plan)
	if !errors.Is(err, adapters.ErrKeyDeletionPlanChanged) || result.Changed() || len(card.TransmittedCommands) != 0 {
		t.Fatalf("wrong-slot apply = %+v, %v, APDUs = %X", result, err, card.TransmittedCommands)
	}
}

func TestSafeNetSlotRemovalRequiresCompanionEvidence(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	certificate := buildCertificateObject(mustCreateSafeNetTestCertificate(t))
	endFailure := errors.New("end slot removal")
	for _, op := range []struct {
		id     string
		remove func(*Adapter, *adapters.Session, piv.Slot) error
	}{
		{piv.OperationDeleteKey, (*Adapter).DeleteKey},
		{piv.OperationResetSlot, (*Adapter).ResetSlot},
	} {
		for _, object := range []struct {
			name  string
			stage string
			tag   uint
		}{
			{"standard", "clear standard slot object", standard},
			{"mirror", "clear mirror public object", mirror},
		} {
			for _, fault := range []string{"opaque clear", "rejected clear", "opaque preflight absence"} {
				t.Run(op.id+"/"+object.name+"/"+fault, func(t *testing.T) {
					storage := &safeNetScenarioEmulator{objects: map[uint][]byte{standard: certificate, mirror: certificate}}
					card := NewDeleteKeyEmulatorCard()
					card.RegisterHandler(isGetDataCommand, storage.handleGetData)
					card.RegisterHandler(isPutDataCommand, storage.handlePutData)
					direct, faultSeen := true, false
					transport := &mutationFaultCard{Card: card, endErr: endFailure, direct: func() bool { return direct }}
					transport.intercept = func(raw []byte) ([]byte, error, bool) {
						direct = true
						if fault == "opaque preflight absence" && isReadObject(raw, object.tag) {
							direct, faultSeen = false, true
							return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil, true
						}
						if fault != "opaque preflight absence" && isPutDataCommand(raw) {
							tag, _, err := decodeSafeNetPutDataCommand(raw)
							if err != nil {
								t.Fatal(err)
							}
							if tag == object.tag {
								faultSeen = true
								if fault == "rejected clear" {
									return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil, true
								}
								direct = false
								return emulator.BuildSuccessResponse(nil), nil, true
							}
						}
						return nil, nil, false
					}
					session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
					stage := "end"
					if fault == "rejected clear" {
						stage = object.stage
					}
					result := requireSafeNetOutcome(t, op.remove(NewAdapter(), session, slot), op.id, stage, piv.Unknown)
					if !errors.Is(result, endFailure) || !faultSeen || !bytes.Equal(storage.objects[object.tag], certificate) {
						t.Fatalf("fault or unchanged object missing: %v", result)
					}
					if fault == "rejected clear" && !iso7816.IsStatus(result, iso7816.SwSecurityNotSatisfied) {
						t.Fatalf("write rejection was lost: %v", result)
					}
				})
			}
		}
	}
}

func TestSafeNetRetiredDeletionRequiresFusion(t *testing.T) {
	card := NewDeleteKeyEmulatorCard()
	session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName("SafeNet eToken"))
	adapter := NewAdapter()
	const slot = piv.Slot(0x83)
	if plan, err := adapter.PlanKeyDeletion(session, slot); plan.Needed() || !errors.Is(err, piv.ErrUnsupportedSlot) {
		t.Fatalf("non-Fusion retired deletion plan = %+v, %v", plan, err)
	}
	for _, remove := range []func(*adapters.Session, piv.Slot) error{adapter.DeleteKey, adapter.ResetSlot} {
		var operation *piv.OperationError
		if err := remove(session, slot); !errors.Is(err, piv.ErrUnsupportedSlot) || !errors.As(err, &operation) || operation.Outcome != piv.NotSent {
			t.Fatalf("non-Fusion retired removal = %v", err)
		}
	}
	if len(card.TransmittedCommands) != 0 {
		t.Fatal("unsupported retired slot reached the card")
	}
}
