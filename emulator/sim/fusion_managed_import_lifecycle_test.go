package sim_test

import (
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionManagedImportPrimarySlots(t *testing.T) {
	var slots []fusionLifecycleSlots
	for i, target := range fusionPrimaryImportTargets {
		slots = append(slots, fusionLifecycleSlots{target, fusionPrimaryImportTargets[(i+1)%len(fusionPrimaryImportTargets)]})
	}
	testFusionManagedImportSlots(t, slots)
}

func TestFusionManagedImportRetiredSlotLifecycle(t *testing.T) {
	retired := fusionRetiredImportTargets()
	last := len(retired) - 1
	testFusionManagedImportSlots(t, []fusionLifecycleSlots{
		{retired[0], retired[1]}, {retired[1], retired[2]}, {retired[last], retired[last-1]},
	})
}

type fusionLifecycleSlots struct {
	target, neighbor fusionImportTarget
}

func testFusionManagedImportSlots(t *testing.T, slots []fusionLifecycleSlots) {
	t.Helper()
	for _, tc := range []struct {
		name      string
		algorithm byte
		curve     elliptic.Curve
		rsaBits   int
	}{
		{"P-256", piv.AlgECCP256, elliptic.P256(), 0},
		{"P-384", piv.AlgECCP384, elliptic.P384(), 0},
		{"RSA-2048", piv.AlgRSA2048, nil, 2048},
		{"RSA-3072", piv.AlgRSA3072, nil, 3072},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var fixture fusionImportFixture
			if tc.curve != nil {
				fixture = newFusionECFixture(t, tc.algorithm, tc.curve)
			} else {
				fixture = newFusionRSAFixture(t, tc.algorithm, tc.rsaBits)
			}
			neighborFixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
			for _, pair := range slots {
				t.Run(pair.target.slot.String(), func(t *testing.T) {
					t.Parallel()
					testFusionManagedImportLifecycle(t, pair.target, pair.neighbor, fixture, neighborFixture)
				})
			}
		})
	}
}

func testFusionManagedImportLifecycle(t *testing.T, target, neighbor fusionImportTarget, fixture, neighborFixture fusionImportFixture) {
	t.Helper()
	const id = "fusion-managed-import"
	slot := target.slot
	standard, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		t.Fatal(err)
	}
	neighborStandard, err := piv.ObjectIDForSlot(neighbor.slot)
	if err != nil {
		t.Fatal(err)
	}
	repo := store.NewMemory()
	device, kit := createTestCard(t, repo, "fusion-public@1", id)
	conn, client := selectedCard(t, device)
	importFusionAdapterFixture(t, conn, kit, neighbor, neighborFixture)
	recorder := &fusionImportRecorder{Conn: conn}
	session, trace := fusionManagedImportSession(device, recorder, kit)
	adapter := safenet.NewAdapter()
	importKey := func() error {
		return adapter.ImportKey(session, slot, fixture.algorithm, fixture.private, piv.PinPolicyDefault, piv.TouchPolicyDefault)
	}
	importAndCheck := func() {
		t.Helper()
		beforeEvents, beforeLogs := len(device.Events()), fusionRawAPDULogCount(trace)
		if err := importKey(); err != nil {
			t.Fatalf("SDK import: %v", err)
		}
		recorder.checkWrites(t, fusionManagedImportFrames(target, fixture))
		if fusionRawAPDULogCount(trace) != beforeLogs {
			t.Fatal("SDK import produced raw APDU log entries")
		}
		var challenges, responses int
		for _, event := range device.Events()[beforeEvents:] {
			switch event.Class {
			case sim.CommandGAChallenge:
				challenges++
			case sim.CommandGAResponse:
				responses++
			}
		}
		if challenges != 1 || responses != 1 {
			t.Fatalf("SDK import authentication exchanges = %d challenges and %d responses, want one each", challenges, responses)
		}
	}
	reopen := func() {
		t.Helper()
		if err := device.Close(); err != nil {
			t.Fatal(err)
		}
		device = reopenTestCard(t, repo, id)
		conn, client = selectedCard(t, device)
		selectFusionAdmin(t, conn)
		recorder = &fusionImportRecorder{Conn: conn}
		session, trace = fusionManagedImportSession(device, recorder, kit)
	}
	checkTarget := func() {
		t.Helper()
		checkFusionManagedImportPublicKey(t, conn, session, target, standard, fixture)
		checkFusionImportedKey(t, client, kit, slot, fixture)
	}
	checkNeighbor := func() {
		t.Helper()
		fusionImportRead(t, conn, neighborStandard, neighborFixture.canonicalMirror, 0)
		fusionImportRead(t, conn, neighbor.mirror, neighborFixture.canonicalMirror, 0)
		if err := client.VerifyPIN(kit.PIN()); err != nil {
			t.Fatal(err)
		}
		if err := checkFusionSignature(client, neighborFixture.algorithm, neighbor.slot, neighborFixture.public); err != nil {
			t.Fatalf("neighboring slot %s key operation: %v", neighbor.slot, err)
		}
	}

	importAndCheck()
	before, beforeLogs := device.Info().Revision, fusionRawAPDULogCount(trace)
	var outcome *piv.OperationError
	if err := importKey(); !errors.Is(err, safenet.ErrImportSlotNotEmpty) || !errors.As(err, &outcome) || outcome.Outcome != piv.NotSent {
		t.Fatalf("SDK import into occupied slot: %v", err)
	}
	recorder.checkWrites(t, nil)
	if device.Info().Revision != before || fusionRawAPDULogCount(trace) != beforeLogs {
		t.Fatal("refused SDK overwrite changed persistent state or logged raw APDUs")
	}
	reopen()
	checkTarget()
	checkNeighbor()

	plan, err := adapter.PlanKeyDeletion(session, slot)
	if err != nil || !plan.Needed() || plan.Slot != slot || plan.Strategy != adapters.KeyDeletionVendorReset || plan.PrivateKeyState != adapters.SlotStateUnknown {
		t.Fatalf("SDK deletion plan = %+v, %v", plan, err)
	}
	recorder.checkWrites(t, nil)
	beforeLogs = fusionRawAPDULogCount(trace)
	result, err := adapter.ApplyPlannedKeyDeletion(session, slot, plan)
	if err != nil || result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
		t.Fatalf("SDK deletion outcome %q: %v", result.Outcome, err)
	}
	if fusionRawAPDULogCount(trace) != beforeLogs {
		t.Fatal("SDK deletion produced raw APDU log entries")
	}
	recorder.checkWrites(t, fusionManagedDeletionFrames(target, standard, true))
	reopen()
	fusionImportRead(t, conn, standard, nil, 0)
	checkFusionImportDeleted(t, conn, client, target, fixture)
	checkNeighbor()

	importAndCheck()
	checkTarget()
	checkNeighbor()
}

func TestFusionManagedImportRetiredSlots(t *testing.T) {
	const id = "fusion-managed-import-retired"
	repo := store.NewMemory()
	device, kit := createTestCard(t, repo, "fusion-public@1", id)
	conn, _ := selectedCard(t, device)
	neighbor := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	importFusionAdapterFixture(t, conn, kit, fusionKeyManagementImportTarget, neighbor)
	recorder := &fusionImportRecorder{Conn: conn}
	session, trace := fusionManagedImportSession(device, recorder, kit)
	adapter := safenet.NewAdapter()
	targets := fusionRetiredImportTargets()
	fixtures := make([]fusionImportFixture, len(targets))
	for i, target := range targets {
		fixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
		fixtures[i] = fixture
		if err := adapter.ImportKey(session, target.slot, fixture.algorithm, fixture.private, piv.PinPolicyDefault, piv.TouchPolicyDefault); err != nil {
			t.Fatalf("SDK import into retired slot %s: %v", target.slot, err)
		}
		recorder.checkWrites(t, fusionManagedImportFrames(target, fixture))
	}
	if fusionRawAPDULogCount(trace) != 0 {
		t.Fatal("SDK import into retired slots produced raw APDU log entries")
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, id)
	conn, _ = selectedCard(t, device)
	recorder = &fusionImportRecorder{Conn: conn}
	session, _ = fusionManagedImportSession(device, recorder, kit)
	for i, target := range targets {
		standard := piv.ObjectCertRetiredKeyMgmtBase + uint(target.slot-0x82)
		checkFusionManagedImportPublicKey(t, conn, session, target, standard, fixtures[i])
		remove := adapter.DeleteKeyWithResult
		if i%2 == 1 {
			remove = adapter.ResetSlotWithResult
		}
		result, err := remove(session, target.slot)
		if err != nil || result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
			t.Fatalf("SDK removal of retired slot %s = %+v, %v", target.slot, result, err)
		}
		recorder.checkWrites(t, fusionManagedDeletionFrames(target, standard, true))
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, id)
	conn, client := selectedCard(t, device)
	selectFusionAdmin(t, conn)
	session, _ = fusionManagedImportSession(device, conn, kit)
	for i, target := range targets {
		standard := piv.ObjectCertRetiredKeyMgmtBase + uint(target.slot-0x82)
		fusionImportRead(t, conn, standard, nil, 0)
		checkFusionImportDeleted(t, conn, client, target, fixtures[i])
	}
	checkFusionManagedImportPublicKey(t, conn, session, fusionKeyManagementImportTarget, piv.ObjectCertKeyMgmt, neighbor)
}

func fusionManagedDeletionFrames(target fusionImportTarget, standard uint, publicObjectsPresent bool) [][]byte {
	var frames [][]byte
	if publicObjectsPresent {
		frames = append(frames, fusionImportPutFrames(standard, []byte{0x53, 0}, false)...)
		frames = append(frames, fusionImportPutFrames(target.mirror, []byte{0x53, 0}, false)...)
	}
	frames = append(frames, fusionImportPutFrames(target.generation, []byte{0x7f, 0x48, 0}, false)...)
	return append(frames, fusionImportPutFrames(target.generation, []byte{0x7f, 0x49, 0}, false)...)
}

func checkFusionManagedImportPublicKey(t *testing.T, conn *sim.Conn, session *adapters.Session, target fusionImportTarget, standard uint, fixture fusionImportFixture) {
	t.Helper()
	selectFusionAdmin(t, conn)
	if ref := fusionImportMetadata(t, conn, target.generation, 0x05, fixture.algorithm, 0xaa); ref != byte(target.slot) {
		t.Fatalf("generation object %06X identifies slot %02X, want %s", target.generation, ref, target.slot)
	}
	continuation := byte(max(0, len(fixture.canonicalMirror)-256))
	fusionImportRead(t, conn, target.mirror, fixture.canonicalMirror, continuation)
	fusionImportRead(t, conn, standard, fixture.canonicalMirror, continuation)
	assertFusionImportMirrorReference(t, conn, target.mirror, standard)
	public, err := safenet.NewAdapter().ReadPublicKey(session, target.slot)
	if err != nil || !piv.PublicKeysEqual(public, fixture.public) {
		t.Fatalf("SDK public key for slot %s: %v", target.slot, err)
	}
}
