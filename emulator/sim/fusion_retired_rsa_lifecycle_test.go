package sim_test

import (
	"crypto/elliptic"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionRetiredVendorRSAImportLifecycle(t *testing.T) {
	targets := fusionRetiredImportTargets()
	neighborFixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	for _, tc := range []struct {
		algorithm byte
		bits      int
	}{
		{piv.AlgRSA2048, 2048},
		{piv.AlgRSA3072, 3072},
	} {
		t.Run(fmt.Sprintf("RSA-%d", tc.bits), func(t *testing.T) {
			t.Parallel()
			fixture := newFusionRSAFixture(t, tc.algorithm, tc.bits)
			wantAlgorithm := fmt.Sprintf("rsa%d", tc.bits)
			for i, target := range targets {
				neighborIndex := i + 1
				if neighborIndex == len(targets) {
					neighborIndex = i - 1
				}
				neighbor := targets[neighborIndex]
				for _, operation := range []struct {
					name  string
					clear func(*safenet.Adapter, *adapters.Session, piv.Slot) (adapters.KeyDeletionResult, error)
				}{
					{"delete", (*safenet.Adapter).DeleteKeyWithResult},
					{"reset", (*safenet.Adapter).ResetSlotWithResult},
				} {
					t.Run(target.slot.String()+"/"+operation.name, func(t *testing.T) {
						t.Parallel()
						testFusionRetiredVendorRSAImportLifecycle(t, target, neighbor, fixture, neighborFixture, wantAlgorithm, operation.clear)
					})
				}
			}
		})
	}
}

func testFusionRetiredVendorRSAImportLifecycle(t *testing.T, target, neighbor fusionImportTarget,
	fixture, neighborFixture fusionImportFixture, wantAlgorithm string,
	clear func(*safenet.Adapter, *adapters.Session, piv.Slot) (adapters.KeyDeletionResult, error),
) {
	t.Helper()
	const id = "fusion-retired-vendor-rsa"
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
	importFusionAdapterFixture(t, conn, kit, target, fixture)

	var session *adapters.Session
	reopen := func() {
		t.Helper()
		if err := device.Close(); err != nil {
			t.Fatal(err)
		}
		device = reopenTestCard(t, repo, id)
		conn, client = selectedCard(t, device)
		selectFusionAdmin(t, conn)
		session, _ = fusionManagedImportSession(device, conn, kit)
	}
	reopen()
	adapter := safenet.NewAdapter()
	before := device.Info().Revision
	if key, err := client.ReadPublicKey(slot); key != nil || !errors.Is(err, piv.ErrMalformedPublicObject) {
		t.Fatalf("generic PIV read of short RSA template: %v", err)
	}
	if key, err := adapter.ReadPublicKey(session, slot); err != nil || !piv.PublicKeysEqual(key, fixture.public) {
		t.Fatalf("SafeNet read of short RSA template: %v", err)
	}
	desc, err := adapter.DescribeSlot(session, slot)
	if err != nil || desc.Slot != slot || desc.KeyAlgorithm != wantAlgorithm ||
		desc.PublicKeyError != nil || desc.PublicKeySource != adapters.PublicKeySourceStoredTemplate ||
		!piv.PublicKeysEqual(desc.PublicKey, fixture.public) || desc.KeyState != adapters.SlotStateUnknown {
		t.Fatalf("describe short RSA template: slot=%s algorithm=%q source=%q state=%q public key error=%v inspection error=%v",
			desc.Slot, desc.KeyAlgorithm, desc.PublicKeySource, desc.KeyState, desc.PublicKeyError, err)
	}
	if cert, err := adapter.ReadCertificate(session, slot); desc.CertState != adapters.SlotStateAbsent ||
		len(cert) != 0 || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
		t.Fatalf("certificate state for short RSA template: state=%q read error=%v", desc.CertState, err)
	}
	if device.Info().Revision != before {
		t.Fatal("public inspection changed persistent state")
	}
	continuation := byte(len(fixture.vendorMirror) - 256)
	fusionImportRead(t, conn, standard, fixture.vendorMirror, continuation)
	fusionImportRead(t, conn, target.mirror, fixture.vendorMirror, continuation)

	result, err := clear(adapter, session, slot)
	if err != nil || result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
		t.Fatalf("clear slot with short RSA template: %+v, %v", result, err)
	}
	reopen()
	fusionImportRead(t, conn, standard, nil, 0)
	checkFusionImportDeleted(t, conn, client, target, fixture)
	if key, err := adapter.ReadPublicKey(session, slot); key != nil || !errors.Is(err, piv.ErrPublicKeyNotFound) {
		t.Fatalf("SafeNet read after clear: %v", err)
	}
	checkFusionManagedImportPublicKey(t, conn, session, neighbor, neighborStandard, neighborFixture)

	switch slot {
	case 0x82, 0x83, 0x95:
		if err := adapter.ImportKey(session, slot, fixture.algorithm, fixture.private, piv.PinPolicyDefault, piv.TouchPolicyDefault); err != nil {
			t.Fatalf("SDK re-import: %v", err)
		}
		reopen()
		checkFusionManagedImportPublicKey(t, conn, session, target, standard, fixture)
		if key, err := client.ReadPublicKey(slot); err != nil || !piv.PublicKeysEqual(key, fixture.public) {
			t.Fatalf("generic PIV read of canonical RSA template: %v", err)
		}
		checkFusionManagedImportPublicKey(t, conn, session, neighbor, neighborStandard, neighborFixture)
	}
}
