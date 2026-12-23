package sim_test

import (
	"bytes"
	"errors"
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
		name         string
		algorithm    byte
		bits         int
		continuation byte
	}{
		{"RSA-2048", piv.AlgRSA2048, 2048, 0x17},
		{"RSA-3072", piv.AlgRSA3072, 3072, 0x97},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const id = "fusion-pkcs11-rsa-import"
			fixture := newFusionRSAFixture(t, tc.algorithm, tc.bits)
			repo := store.NewMemory()
			device, kit := createTestCardFromSpec(t, repo, id, populatedFusionImage(t))
			conn, client := selectedCard(t, device)
			neighbor := testReadObject(t, client, piv.ObjectCertDigitalSig)
			importFusionPKCS11RSA(t, conn, kit, fixture)

			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			conn, client = selectedCard(t, device)
			if key, err := client.ReadPublicKey(fusionImportSlot); key != nil || !errors.Is(err, piv.ErrMalformedPublicObject) {
				t.Fatalf("generic PIV read of short RSA template: %v", err)
			}

			recorder := &fusionImportRecorder{Conn: conn}
			session := adapters.NewSession(piv.NewClient(recorder),
				adapters.WithReaderName(device.Info().ReaderName),
				adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM()),
			)
			adapter := safenet.NewAdapter()
			before := device.Info().Revision
			key, err := adapter.ReadPublicKey(session, fusionImportSlot)
			if err != nil || !piv.PublicKeysEqual(key, fixture.public) {
				t.Fatalf("SafeNet read of imported public key: %v", err)
			}
			desc, err := adapter.DescribeSlot(session, fusionImportSlot)
			if err != nil || desc.PublicKeyError != nil || desc.PublicKeySource != adapters.PublicKeySourceStoredTemplate ||
				!piv.PublicKeysEqual(desc.PublicKey, fixture.public) || desc.KeyState != adapters.SlotStateUnknown {
				t.Fatalf("describe imported public key: source=%q state=%q public key error=%v inspection error=%v",
					desc.PublicKeySource, desc.KeyState, desc.PublicKeyError, err)
			}
			cert, err := adapter.ReadCertificate(session, fusionImportSlot)
			if desc.CertState != adapters.SlotStateAbsent || len(cert) != 0 || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("certificate state for imported key: state=%q read error=%v", desc.CertState, err)
			}

			plan, err := adapter.PlanKeyDeletion(session, fusionImportSlot)
			if err != nil || plan.Slot != fusionImportSlot || plan.Strategy != adapters.KeyDeletionVendorReset ||
				plan.PrivateKeyState != adapters.SlotStateUnknown {
				t.Fatalf("plan deletion of imported key: %+v, %v", plan, err)
			}
			recorder.checkWrites(t, nil)
			if device.Info().Revision != before {
				t.Fatal("read and deletion planning changed persistent state")
			}
			fusionImportRead(t, conn, piv.ObjectCertKeyMgmt, fixture.vendorMirror, tc.continuation)
			fusionImportRead(t, conn, fusionImportMirrorTag, fixture.vendorMirror, tc.continuation)
			checkFusionImportedKey(t, client, kit, fixture)

			result, err := adapter.ApplyPlannedKeyDeletion(session, fusionImportSlot, plan)
			if err != nil || result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
				t.Fatalf("delete imported key: %+v, %v", result, err)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			conn, client = selectedCard(t, device)
			selectFusionAdmin(t, conn)
			checkFusionImportDeleted(t, conn, client, fixture)
			fusionImportRead(t, conn, piv.ObjectCertKeyMgmt, nil, 0)
			if got := testReadObject(t, client, piv.ObjectCertDigitalSig); !bytes.Equal(got, neighbor) {
				t.Fatal("slot 9C object changed during import or deletion of slot 9D")
			}

			t.Run("certificate round trip", func(t *testing.T) {
				importFusionPKCS11RSA(t, conn, kit, fixture)
				session.Client = client
				cert := fusionTestCertificate(t, fixture.public)
				if err := adapter.PutCertificate(session, fusionImportSlot, cert); err != nil {
					t.Fatalf("install matching certificate: %v", err)
				}
				assertFusionObjectPair(t, client, piv.ObjectCertKeyMgmt, fusionImportMirrorTag, true)
				if stored, err := client.ReadCertificate(fusionImportSlot); err != nil || !bytes.Equal(stored, cert) {
					t.Fatalf("read matching certificate: %v", err)
				}
				if err := adapter.DeleteCertificate(session, fusionImportSlot); err != nil {
					t.Fatalf("remove matching certificate: %v", err)
				}
				assertFusionObjectPair(t, client, piv.ObjectCertKeyMgmt, fusionImportMirrorTag, true)
				data := testReadObject(t, client, piv.ObjectCertKeyMgmt)
				key, recovered, err := piv.ParsePublicKeyObjectWithProvenance(data)
				if err != nil || !recovered || !piv.PublicKeysEqual(key, fixture.public) {
					t.Fatalf("read recovered canonical public template: recovered=%t, error=%v", recovered, err)
				}
				if cert, err := adapter.ReadCertificate(session, fusionImportSlot); len(cert) != 0 || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("certificate read after removal: %v", err)
				}
			})
		})
	}
}

func importFusionPKCS11RSA(t *testing.T, conn *sim.Conn, kit *sim.Credentials, fixture fusionImportFixture) {
	t.Helper()
	selectFusionAdmin(t, conn)
	fusionImportAuthenticate(t, conn, kit.MGM())
	writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components)
	fusionImportPut(t, conn, fusionImportMirrorTag, fixture.vendorMirror, 0x9000)
}
