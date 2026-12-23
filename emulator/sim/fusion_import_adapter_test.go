package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionPKCS11RSAImportAdapterLifecycle(t *testing.T) {
	for _, tc := range []struct {
		algorithm    byte
		bits         int
		continuation byte
	}{
		{piv.AlgRSA2048, 2048, 0x17},
		{piv.AlgRSA3072, 3072, 0x97},
	} {
		t.Run(fmt.Sprintf("RSA-%d", tc.bits), func(t *testing.T) {
			t.Parallel()
			fixture := newFusionRSAFixture(t, tc.algorithm, tc.bits)
			wantAlgorithm := fmt.Sprintf("rsa%d", tc.bits)
			for i, target := range fusionPrimaryImportTargets {
				neighbor := fusionPrimaryImportTargets[(i+1)%len(fusionPrimaryImportTargets)]
				t.Run(target.slot.String(), func(t *testing.T) {
					t.Parallel()
					testFusionPKCS11RSAImportAdapterLifecycle(t, target, neighbor, fixture, wantAlgorithm, tc.continuation)
				})
			}
		})
	}
}

func testFusionPKCS11RSAImportAdapterLifecycle(t *testing.T, target, neighbor fusionImportTarget, fixture fusionImportFixture, wantAlgorithm string, continuation byte) {
	const id = "fusion-pkcs11-rsa-import"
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
	conn, _ := selectedCard(t, device)
	neighborFixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	importFusionAdapterFixture(t, conn, kit, neighbor, neighborFixture)
	importFusionAdapterFixture(t, conn, kit, target, fixture)

	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, id)
	conn, client := selectedCard(t, device)
	if key, err := client.ReadPublicKey(slot); key != nil || !errors.Is(err, piv.ErrMalformedPublicObject) {
		t.Fatalf("generic PIV read of short RSA template: %v", err)
	}

	recorder := &fusionImportRecorder{Conn: conn}
	session := adapters.NewSession(piv.NewClient(recorder),
		adapters.WithReaderName(device.Info().ReaderName),
		adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM()),
	)
	adapter := safenet.NewAdapter()
	before := device.Info().Revision
	key, err := adapter.ReadPublicKey(session, slot)
	if err != nil || !piv.PublicKeysEqual(key, fixture.public) {
		t.Fatalf("SafeNet read of imported public key: %v", err)
	}
	desc, err := adapter.DescribeSlot(session, slot)
	if err != nil || desc.Slot != slot || desc.KeyAlgorithm != wantAlgorithm ||
		desc.PublicKeyError != nil || desc.PublicKeySource != adapters.PublicKeySourceStoredTemplate ||
		!piv.PublicKeysEqual(desc.PublicKey, fixture.public) || desc.KeyState != adapters.SlotStateUnknown {
		t.Fatalf("describe imported public key: slot=%s algorithm=%q source=%q state=%q public key error=%v inspection error=%v",
			desc.Slot, desc.KeyAlgorithm, desc.PublicKeySource, desc.KeyState, desc.PublicKeyError, err)
	}
	cert, err := adapter.ReadCertificate(session, slot)
	if desc.CertState != adapters.SlotStateAbsent || len(cert) != 0 || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
		t.Fatalf("certificate state for imported key: state=%q read error=%v", desc.CertState, err)
	}

	plan, err := adapter.PlanKeyDeletion(session, slot)
	if err != nil || plan.Slot != slot || plan.Strategy != adapters.KeyDeletionVendorReset ||
		plan.PrivateKeyState != adapters.SlotStateUnknown {
		t.Fatalf("plan deletion of imported key: %+v, %v", plan, err)
	}
	recorder.checkWrites(t, nil)
	if device.Info().Revision != before {
		t.Fatal("read and deletion planning changed persistent state")
	}
	fusionImportRead(t, conn, standard, fixture.vendorMirror, continuation)
	fusionImportRead(t, conn, target.mirror, fixture.vendorMirror, continuation)
	if err := checkFusionSignature(client, fixture.algorithm, slot, fixture.public); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("imported key operation without PIN: %v", err)
	}
	verifyPIN := func() {
		t.Helper()
		if err := client.VerifyPIN(kit.PIN()); err != nil {
			t.Fatal(err)
		}
	}
	verifyPIN()
	if err := checkFusionSignature(client, fixture.algorithm, slot, fixture.public); err != nil {
		t.Fatalf("host verification of imported key operation: %v", err)
	}

	checkNeighbor := func() {
		t.Helper()
		fusionImportRead(t, conn, neighborStandard, neighborFixture.vendorMirror, 0)
		fusionImportRead(t, conn, neighbor.mirror, neighborFixture.vendorMirror, 0)
		if err := checkFusionSignature(client, neighborFixture.algorithm, neighbor.slot, neighborFixture.public); err != nil {
			t.Fatalf("neighboring slot %s key operation: %v", neighbor.slot, err)
		}
	}

	result, err := adapter.ApplyPlannedKeyDeletion(session, slot, plan)
	if err != nil || result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
		t.Fatalf("delete imported key: %+v, %v", result, err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, id)
	conn, client = selectedCard(t, device)
	selectFusionAdmin(t, conn)
	if ref := fusionImportMetadata(t, conn, target.generation, 0x03, 0xff, 0); ref != byte(slot) {
		t.Fatalf("empty generation metadata key reference = %02X, want %s", ref, slot)
	}
	fusionImportRead(t, conn, standard, nil, 0)
	fusionImportRead(t, conn, target.mirror, nil, 0)
	verifyPIN()
	if err := checkFusionSignature(client, fixture.algorithm, slot, fixture.public); !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
		t.Fatalf("operation after deletion: %v", err)
	}
	checkNeighbor()

	importFusionAdapterFixture(t, conn, kit, target, fixture)
	session.Client = client
	cert = fusionTestCertificate(t, fixture.public)
	if err := adapter.PutCertificate(session, slot, cert); err != nil {
		t.Fatalf("install matching certificate: %v", err)
	}
	assertFusionObjectPair(t, client, standard, target.mirror, true)
	if stored, err := client.ReadCertificate(slot); err != nil || !bytes.Equal(stored, cert) {
		t.Fatalf("read matching certificate: %v", err)
	}
	verifyPIN()
	checkNeighbor()
	if err := adapter.DeleteCertificate(session, slot); err != nil {
		t.Fatalf("remove matching certificate: %v", err)
	}
	assertFusionObjectPair(t, client, standard, target.mirror, true)
	data := testReadObject(t, client, standard)
	key, recovered, err := piv.ParsePublicKeyObjectWithProvenance(data)
	if err != nil || !recovered || !piv.PublicKeysEqual(key, fixture.public) {
		t.Fatalf("read recovered canonical public template: recovered=%t, error=%v", recovered, err)
	}
	if cert, err := adapter.ReadCertificate(session, slot); len(cert) != 0 || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
		t.Fatalf("certificate read after removal: %v", err)
	}
	verifyPIN()
	if err := checkFusionSignature(client, fixture.algorithm, slot, fixture.public); err != nil {
		t.Fatalf("operation after certificate removal: %v", err)
	}
	checkNeighbor()
}

func importFusionAdapterFixture(t *testing.T, conn *sim.Conn, kit *sim.Credentials, target fusionImportTarget, fixture fusionImportFixture) {
	t.Helper()
	selectFusionAdmin(t, conn)
	fusionImportAuthenticate(t, conn, kit.MGM())
	for _, component := range fixture.components {
		fusionImportPut(t, conn, target.generation, component.encode(fixture.algorithm), iso7816.SwSuccess)
	}
	fusionImportPut(t, conn, target.mirror, fixture.vendorMirror, iso7816.SwSuccess)
}
