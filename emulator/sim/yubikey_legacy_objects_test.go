package sim_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/vendors"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func legacySlots(neo bool) []piv.Slot {
	slots := []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth}
	if !neo {
		for slot := piv.Slot(0x82); piv.IsRetiredSlot(slot); slot++ {
			slots = append(slots, slot)
		}
	}
	return slots
}

func TestLegacyYubiKeyPublicObjects(t *testing.T) {
	for _, tc := range []struct {
		model string
		neo   bool
	}{{neoModel, true}, {yubiKey4Model, false}} {
		t.Run(tc.model, func(t *testing.T) {
			repo := store.NewMemory()
			dev, kit := createCard(t, repo, tc.model)
			checkDeviceOnCleanup(t, dev)
			client, _, conn := selectTestCard(t, dev)
			value, err := piv.EncodePublicKeyObject(piv.AlgECCP256, lifecycleP256Key(t).Public())
			if err != nil {
				t.Fatal(err)
			}
			tags := []uint{0x5fff00, 0x5fff02, 0x5fffff}
			if tc.neo {
				tags = append(tags, 0x5fff82, 0x5fff95)
			}
			for _, slot := range legacySlots(tc.neo) {
				tag, err := yubikey.PublicKeyObjectID(slot)
				if err != nil {
					t.Fatal(err)
				}
				tags = append(tags, tag)
			}
			for _, tag := range tags {
				if _, err := client.GetData(tag); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("absent %X: %v", tag, err)
				}
				if err := client.PutData(tag, value); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("unauthorized write %X: %v", tag, err)
				}
				if err := client.PutData(tag, []byte{0x53, 0}); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("unauthorized clear %X: %v", tag, err)
				}
			}
			for tag := uint(0x5fff00); tag <= 0x5fffff; tag++ {
				if _, err := client.GetData(tag); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("empty object %X: %v", tag, err)
				}
			}
			if tc.neo {
				for slot := piv.Slot(0x82); piv.IsRetiredSlot(slot); slot++ {
					if _, err := client.ReadCertificate(slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
						t.Fatalf("empty NEO retired certificate %s: %v", slot, err)
					}
				}
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			for _, tag := range tags {
				if err := client.PutData(tag, value); err != nil {
					t.Fatalf("write %X: %v", tag, err)
				}
			}
			if tc.neo {
				if _, err := client.GenerateKeyPair(0x82, piv.AlgECCP256); !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
					t.Fatalf("retired private key generation: %v", err)
				}
				if err := client.ImportKey(0x82, piv.AlgECCP256, lifecycleP256Key(t), 0, 0); !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
					t.Fatalf("retired private key import: %v", err)
				}
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			dev = reopenTestCard(t, repo, "card")
			client, _, conn = selectTestCard(t, dev)
			for _, tag := range tags {
				got, err := client.GetData(tag)
				if err != nil || !bytes.Equal(got, value) {
					t.Fatalf("read %X: %v", tag, err)
				}
				if err := client.PutData(tag, []byte{0x53, 0}); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("unauthorized clear %X: %v", tag, err)
				}
				got, err = client.GetData(tag)
				if err != nil || !bytes.Equal(got, value) {
					t.Fatalf("object changed after denied clear %X: %v", tag, err)
				}
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			for _, tag := range tags {
				if err := client.PutData(tag, []byte{0x53, 0}); err != nil {
					t.Fatalf("clear %X: %v", tag, err)
				}
				if _, err := client.GetData(tag); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("read cleared %X: %v", tag, err)
				}
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			dev = reopenTestCard(t, repo, "card")
			client, _, _ = selectTestCard(t, dev)
			for _, tag := range tags {
				if _, err := client.GetData(tag); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("reopened cleared %X: %v", tag, err)
				}
			}
		})
	}
}

func TestNEORetiredCertificateObjectIsSeparateFromPrivateKey(t *testing.T) {
	for _, slot := range []piv.Slot{0x82, 0x95} {
		t.Run(slot.String(), func(t *testing.T) {
			repo := store.NewMemory()
			dev, kit := createCard(t, repo, neoModel)
			client, rt, conn := selectTestCard(t, dev)
			der := lifecycleCertificate(t, lifecycleP256Key(t))
			if err := client.PutCertificate(slot, der); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("unauthorized certificate write: %v", err)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			if err := client.PutCertificate(slot, der); err != nil {
				t.Fatalf("certificate write: %v", err)
			}
			got, err := client.ReadCertificate(slot)
			if err != nil || !bytes.Equal(got, der) {
				t.Fatalf("certificate read: %v", err)
			}
			if _, err := client.GenerateKeyPair(slot, piv.AlgECCP256); !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
				t.Fatalf("retired key generation: %v", err)
			}
			if _, err := rt.Adapter.(*yubikey.Adapter).GenerateKey(rt.Session, slot, piv.AlgECCP256, 0, 0); !errors.Is(err, yubikey.ErrKeyMutationUnsupported) {
				t.Fatalf("retired SDK key generation: %v", err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			dev = reopenTestCard(t, repo, "card")
			client, _, conn = selectTestCard(t, dev)
			got, err = client.ReadCertificate(slot)
			if err != nil || !bytes.Equal(got, der) {
				t.Fatalf("reopened certificate: %v", err)
			}
			if err := client.PutCertificate(slot, der); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("unauthorized replacement: %v", err)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			tag, err := piv.ObjectIDForSlot(slot)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.PutData(tag, []byte{0x53, 0}); err != nil {
				t.Fatalf("clear retired certificate: %v", err)
			}
			if _, err := client.ReadCertificate(slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("cleared retired certificate: %v", err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			dev = reopenTestCard(t, repo, "card")
			client, _, _ = selectTestCard(t, dev)
			if _, err := client.ReadCertificate(slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("reopened cleared certificate: %v", err)
			}
		})
	}
}

func TestLegacyYubiKeySnapshotCompatibility(t *testing.T) {
	for _, tc := range []struct {
		model string
		neo   bool
	}{{neoModel, true}, {yubiKey4Model, false}} {
		for _, partial := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/partial=%t", tc.model, partial), func(t *testing.T) {
				repo := store.NewMemory()
				dev, kit := createCard(t, repo, tc.model)
				client, _, conn := selectTestCard(t, dev)
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
					t.Fatal(err)
				}
				existing := lifecycleCertificate(t, lifecycleP256Key(t))
				if err := client.PutCertificate(piv.SlotSignature, existing); err != nil {
					t.Fatal(err)
				}
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				if err := dev.Close(); err != nil {
					t.Fatal(err)
				}
				lease, err := repo.Open(t.Context(), "card")
				if err != nil {
					t.Fatal(err)
				}
				rev, data, err := lease.Load()
				if err != nil {
					t.Fatal(err)
				}
				snapshot, _, _, err := state.Decode(data, vendors.Lookup)
				if err != nil {
					t.Fatal(err)
				}
				slots := legacySlots(tc.neo)
				wantCells := 1 + 2*len(slots)
				if len(snapshot.Initial.Cells) != wantCells || len(snapshot.Current.Cells) != wantCells {
					t.Fatalf("unexpected initial/current cell counts: %d/%d, want %d", len(snapshot.Initial.Cells), len(snapshot.Current.Cells), wantCells)
				}
				if partial {
					slots = slots[:1]
				}
				for _, slot := range slots {
					key := fmt.Sprintf("slot%02x-key", byte(slot))
					if _, ok := snapshot.Initial.Cells[key]; !ok {
						t.Fatalf("initial snapshot missing %s", key)
					}
					if _, ok := snapshot.Current.Cells[key]; !ok {
						t.Fatalf("current snapshot missing %s", key)
					}
					delete(snapshot.Initial.Cells, key)
					delete(snapshot.Current.Cells, key)
				}
				data, err = snapshot.Encode()
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err = lease.Commit(rev, data); err != nil {
					t.Fatal(err)
				}
				if err = lease.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := sim.Open(t.Context(), repo, "card")
				if partial {
					if reopened != nil {
						reopened.Close()
					}
					if !errors.Is(err, store.ErrCorrupt) {
						t.Fatalf("partial deletion: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				client, _, conn = selectTestCard(t, reopened)
				got, err := client.ReadCertificate(piv.SlotSignature)
				if err != nil || !bytes.Equal(got, existing) {
					t.Fatalf("existing object: %v", err)
				}
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
					t.Fatal(err)
				}
				tag, _ := yubikey.PublicKeyObjectID(piv.SlotAuthentication)
				value, err := piv.EncodePublicKeyObject(piv.AlgECCP256, lifecycleP256Key(t).Public())
				if err != nil {
					t.Fatal(err)
				}
				if err := client.PutData(tag, value); err != nil {
					t.Fatal(err)
				}
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				if err := reopened.Close(); err != nil {
					t.Fatal(err)
				}
				reopened = reopenTestCard(t, repo, "card")
				client, _, _ = selectTestCard(t, reopened)
				got, err = client.GetData(tag)
				if err != nil || !bytes.Equal(got, value) {
					t.Fatalf("reopened object: %v", err)
				}
				got, err = client.ReadCertificate(piv.SlotSignature)
				if err != nil || !bytes.Equal(got, existing) {
					t.Fatalf("reopened existing object: %v", err)
				}
			})
		}
	}
}

// A snapshot produced by the original standalone-object implementation already
// has populated slot-key cells but none of the newer sparse objects.
func TestLegacyYubiKeyStandaloneSnapshotPreservesObjects(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model} {
		t.Run(model, func(t *testing.T) {
			repo := store.NewMemory()
			dev, kit := createCard(t, repo, model)
			client, _, conn := selectTestCard(t, dev)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			oldValue, err := piv.EncodePublicKeyObject(piv.AlgECCP256, lifecycleP256Key(t).Public())
			if err != nil {
				t.Fatal(err)
			}
			tag, _ := yubikey.PublicKeyObjectID(piv.SlotAuthentication)
			if err := client.PutData(tag, oldValue); err != nil {
				t.Fatal(err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			dev = reopenTestCard(t, repo, "card")
			client, _, conn = selectTestCard(t, dev)
			got, err := client.GetData(tag)
			if err != nil || !bytes.Equal(got, oldValue) {
				t.Fatalf("prior public key: %v", err)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			newValue := []byte{0x53, 3, 1, 2, 3}
			if err := client.PutData(0x5fff02, newValue); err != nil {
				t.Fatal(err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			dev = reopenTestCard(t, repo, "card")
			client, _, _ = selectTestCard(t, dev)
			got, err = client.GetData(tag)
			if err != nil || !bytes.Equal(got, oldValue) {
				t.Fatalf("reopened prior public key: %v", err)
			}
			got, err = client.GetData(0x5fff02)
			if err != nil || !bytes.Equal(got, newValue) {
				t.Fatalf("reopened new object: %v", err)
			}
		})
	}
}
