package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionRetiredDeletionRejectsUnverifiedPreflight(t *testing.T) {
	target := fusionRetiredImportTargets()[1]
	metadata := fusionDeletionMetadataCommand(target)
	for _, tc := range []struct {
		name              string
		command, from, to []byte
		stage             string
	}{
		{"wrong admin version", []byte{0x81, 0xcb, 0xdf, 0x30, 8}, []byte("v4.00"), []byte("v4.01"), "read-version"},
		{"wrong slot", metadata, []byte{0x83, 1, 0x83}, []byte{0x83, 1, 0x82}, "inspect deletion metadata"},
		{"duplicate slot", metadata, []byte{0x90, 0}, []byte{0x83, 1, 0x83, 0x90, 0}, "inspect deletion metadata"},
		{"ambiguous status", metadata, []byte{0x8a, 1, 3}, []byte{0x8a, 1, 4}, "inspect deletion metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-deletion-preflight")
			conn, _ := selectedCard(t, device)
			recorder := &fusionImportRecorder{Conn: conn}
			transport := &fusionImportReplyOverride{
				fusionImportRecorder: recorder, command: tc.command, from: tc.from, to: tc.to, remaining: 1,
			}
			session, _ := fusionManagedImportSession(device, transport, kit)
			adapter := safenet.NewAdapter()
			if plan, err := adapter.PlanKeyDeletion(session, target.slot); err == nil || plan.Needed() || !transport.replaced {
				t.Fatalf("SDK accepted unverified removal plan: %+v, %v", plan, err)
			}
			transport.remaining, transport.replaced = 1, false
			plan := adapters.KeyDeletionPlan{Slot: target.slot, Strategy: adapters.KeyDeletionVendorReset}
			result, err := adapter.ApplyPlannedKeyDeletion(session, target.slot, plan)
			var operation *piv.OperationError
			if !transport.replaced || result.Changed() || !errors.As(err, &operation) || operation.Stage != tc.stage || operation.Outcome != piv.NotSent {
				t.Fatalf("SDK removal after unverified preflight: %+v, %v", result, err)
			}
			recorder.checkWrites(t, nil)
			for _, event := range device.Events() {
				if event.Class == sim.CommandGAChallenge || event.Class == sim.CommandGAResponse {
					t.Fatal("failed preflight reached management authentication")
				}
			}
		})
	}
}

func TestFusionPrimaryDeletionRejectsContinuedAbsence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tag    uint
		status uint16
	}{
		{"standard", piv.ObjectCertKeyMgmt, iso7816.SwFileNotFound},
		{"mirror", fusionImportMirrorTag, iso7816.SwReferencedDataNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-deletion-continued-absence")
			conn, _ := selectedCard(t, device)
			recorder := &fusionImportRecorder{Conn: conn}
			transport := &fusionContinuedAbsence{fusionImportRecorder: recorder, tag: tc.tag, status: tc.status}
			session, _ := fusionManagedImportSession(device, transport, kit)
			result, err := safenet.NewAdapter().DeleteKeyWithResult(session, fusionImportSlot)
			var operation *piv.OperationError
			if !transport.handled || result.Changed() || !errors.As(err, &operation) || operation.Stage != "inspect "+tc.name+" slot object" ||
				operation.Outcome != piv.NotSent || !iso7816.IsStatus(err, tc.status) {
				t.Fatalf("continued absence allowed slot deletion: %+v, %v", result, err)
			}
			recorder.checkWrites(t, nil)
			for _, event := range device.Events() {
				if event.Class == sim.CommandGAChallenge || event.Class == sim.CommandGAResponse {
					t.Fatal("unverified public object reached management authentication")
				}
			}
		})
	}
}

func TestFusionRetiredDeletionStopsOnManagementAuthenticationFailure(t *testing.T) {
	for _, badChallenge := range []bool{false, true} {
		name := "rejected credential"
		if badChallenge {
			name = "malformed challenge"
		}
		t.Run(name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-deletion-authentication")
			conn, _ := selectedCard(t, device)
			recorder := &fusionImportRecorder{Conn: conn}
			transport := &fusionImportReplyOverride{fusionImportRecorder: recorder}
			if badChallenge {
				transport.command = []byte{0, 0x87, 8, 0x9b, 4, 0x7c, 2, 0x81, 0, 0}
				transport.from, transport.to = []byte{0x7c, 0x12, 0x81, 0x10}, []byte{0x7c, 0x12, 0x82, 0x10}
				transport.remaining = 1
			}
			session, trace := fusionManagedImportSession(device, transport, kit)
			if !badChallenge {
				adapters.WithManagementCredentials(piv.AlgAES128, make([]byte, 16))(session)
			}
			result, err := safenet.NewAdapter().ResetSlotWithResult(session, 0x83)
			var operation *piv.OperationError
			if result.Changed() || !errors.As(err, &operation) || operation.Stage != "authentication" || operation.Outcome != piv.NotSent {
				t.Fatalf("authentication failure allowed slot reset: %+v, %v", result, err)
			}
			if badChallenge && !transport.replaced || !badChallenge && !iso7816.IsStatus(err, iso7816.SwConditionsNotMet) {
				t.Fatalf("authentication failure cause was lost: %v", err)
			}
			recorder.checkWrites(t, nil)
			if fusionRawAPDULogCount(trace) != 0 {
				t.Fatal("authentication failure produced raw APDU log entries")
			}
		})
	}
}

func TestFusionManagedDeletionEvidence(t *testing.T) {
	fixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	for _, target := range []fusionImportTarget{fusionKeyManagementImportTarget, fusionRetiredImportTargets()[1]} {
		t.Run(target.slot.String(), func(t *testing.T) {
			standard, err := piv.ObjectIDForSlot(target.slot)
			if err != nil {
				t.Fatal(err)
			}
			metadata := fusionDeletionMetadataCommand(target)
			metadataOccurrence := 1
			if piv.IsRetiredSlot(target.slot) {
				metadataOccurrence = 2
			}
			for _, tc := range []struct {
				name              string
				command, from, to []byte
				occurrence        int
				fault             sim.Fault
				stage             string
				outcome           piv.Outcome
			}{
				{"post metadata rejected", metadata, []byte{0x90, 0}, []byte{0x6a, 0x82}, metadataOccurrence, sim.Fault{}, "verify cleared generation metadata", piv.Unknown},
				{"post metadata malformed", metadata, []byte{0x9d, 1, 0}, []byte{0x9d, 0}, metadataOccurrence, sim.Fault{}, "verify cleared generation metadata", piv.Unknown},
				{"post metadata says occupied", metadata, []byte{0x8a, 1, 3}, []byte{0x8a, 1, 5}, metadataOccurrence, sim.Fault{}, "verify cleared generation metadata", piv.Unknown},
				{"post metadata continuation rejected", metadata, []byte{0x90, 0}, []byte{0x61, 1}, metadataOccurrence,
					sim.Fault{Class: sim.CommandGetResponse, Point: sim.FaultRejectBefore, Occurrence: 1}, "verify cleared generation metadata", piv.Unknown},
				{"standard object still present", fusionDeletionPublicCommand(standard), []byte{0x6a, 0x80}, append(bytes.Clone(fixture.canonicalMirror), 0x90, 0),
					2, sim.Fault{}, "verify cleared object", piv.Unknown},
				{"post mirror continuation rejected", fusionDeletionPublicCommand(target.mirror), []byte{0x6a, 0x80}, []byte{0x61, 1}, 2,
					sim.Fault{Class: sim.CommandGetResponse, Point: sim.FaultRejectBefore, Occurrence: 1}, "verify cleared object", piv.Unknown},
				{"standard object absent 6A82", fusionDeletionPublicCommand(standard), []byte{0x6a, 0x80}, []byte{0x6a, 0x82}, 2, sim.Fault{}, "", piv.Applied},
				{"mirror object absent 6A88", fusionDeletionPublicCommand(target.mirror), []byte{0x6a, 0x80}, []byte{0x6a, 0x88}, 2, sim.Fault{}, "", piv.Applied},
				{"end failed after confirmation", nil, nil, nil, 0, sim.Fault{Point: sim.FaultEndFails, Occurrence: 1}, "end", piv.Applied},
			} {
				t.Run(tc.name, func(t *testing.T) {
					device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-deletion-evidence")
					conn, _ := selectedCard(t, device)
					importFusionAdapterFixture(t, conn, kit, target, fixture)
					recorder := &fusionImportRecorder{Conn: conn}
					transport := &fusionImportReplyOverride{
						fusionImportRecorder: recorder, command: tc.command, from: tc.from, to: tc.to, remaining: tc.occurrence,
					}
					session, trace := fusionManagedImportSession(device, transport, kit)
					if tc.fault.Point != "" {
						if err := device.InjectFault(tc.fault); err != nil {
							t.Fatal(err)
						}
					}
					result, err := safenet.NewAdapter().DeleteKeyWithResult(session, target.slot)
					if tc.command != nil && !transport.replaced {
						t.Fatalf("did not exercise the planned response: %v", err)
					}
					if tc.stage == "" {
						if err != nil {
							t.Fatalf("attested absence was rejected: %v", err)
						}
					} else {
						var operation *piv.OperationError
						if !errors.As(err, &operation) || operation.Operation != piv.OperationDeleteKey || operation.Stage != tc.stage || operation.Outcome != tc.outcome {
							t.Fatalf("SDK removal = %+v, %v, want stage %q outcome %v", result, err, tc.stage, tc.outcome)
						}
					}
					if tc.outcome == piv.Applied {
						if result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
							t.Fatalf("confirmed removal lost its result: %+v, %v", result, err)
						}
					} else {
						var mutation *adapters.SlotMutationError
						if result.Changed() || !errors.As(err, &mutation) || mutation.Stage != tc.stage || !mutation.PrivateKeyMayHaveChanged {
							t.Fatalf("unverified removal claimed success or lost mutation evidence: %+v, %v", result, err)
						}
					}
					if tc.fault.Point != "" && !errors.Is(err, sim.ErrTransport) {
						t.Fatalf("transport failure missing: %v", err)
					}
					recorder.checkWrites(t, fusionManagedDeletionFrames(target, standard, true))
					if fusionRawAPDULogCount(trace) != 0 {
						t.Fatal("removal produced raw APDU log entries")
					}
				})
			}
		})
	}
}

func TestFusionRetiredDeletionClearsOrphanAfterInterruptedImport(t *testing.T) {
	const id = "fusion-retired-orphan"
	target := fusionRetiredImportTargets()[1]
	standard, err := piv.ObjectIDForSlot(target.slot)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	repo := store.NewMemory()
	device, kit := createTestCard(t, repo, "fusion-public@1", id)
	conn, _ := selectedCard(t, device)
	session, _ := fusionManagedImportSession(device, conn, kit)
	adapter := safenet.NewAdapter()
	if err := device.InjectFault(sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultDropAfterCommit, Occurrence: len(fixture.components)}); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ImportKey(session, target.slot, fixture.algorithm, fixture.private, 0, 0); !errors.Is(err, sim.ErrTransport) {
		t.Fatalf("interrupted import: %v", err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, id)
	conn, client := selectedCard(t, device)
	selectFusionAdmin(t, conn)
	fusionImportMetadata(t, conn, target.generation, 0x05, fixture.algorithm, 0xaa)
	fusionImportRead(t, conn, standard, nil, 0)
	fusionImportRead(t, conn, target.mirror, nil, 0)
	checkFusionImportedKey(t, client, kit, target.slot, fixture)
	recorder := &fusionImportRecorder{Conn: conn}
	session, _ = fusionManagedImportSession(device, recorder, kit)
	plan, err := adapter.PlanKeyDeletion(session, target.slot)
	if err != nil || !plan.Needed() || plan.PrivateKeyState != adapters.SlotStateUnknown {
		t.Fatalf("plan for private key without public objects: %+v, %v", plan, err)
	}
	recorder.checkWrites(t, nil)
	result, err := adapter.ApplyPlannedKeyDeletion(session, target.slot, plan)
	if err != nil || result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
		t.Fatalf("remove private key without public objects: %+v, %v", result, err)
	}
	recorder.checkWrites(t, fusionManagedDeletionFrames(target, standard, false))
	checkFusionImportDeleted(t, conn, client, target, fixture)
}

func fusionDeletionMetadataCommand(target fusionImportTarget) []byte {
	return (&iso7816.Command{Cla: 0x81, Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x4d, iso7816.EncodeTag(target.generation)), Le: 256}).Bytes()
}

func fusionDeletionPublicCommand(tag uint) []byte {
	return (&iso7816.Command{Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: fusionImportSelector(tag), Le: 256}).Bytes()
}
