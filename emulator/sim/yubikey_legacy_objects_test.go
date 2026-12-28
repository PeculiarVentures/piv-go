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
			dev, kit := createCard(t, store.NewMemory(), tc.model)
			checkDeviceOnCleanup(t, dev)
			client, _, conn := selectTestCard(t, dev)
			value, err := piv.EncodePublicKeyObject(piv.AlgECCP256, lifecycleP256Key(t).Public())
			if err != nil {
				t.Fatal(err)
			}
			for _, slot := range legacySlots(tc.neo) {
				tag, err := yubikey.PublicKeyObjectID(slot)
				if err != nil {
					t.Fatal(err)
				}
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
			if _, err := client.GetData(0x5fff01); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("attestation object: %v", err)
			}
			if _, err := client.GetData(0x5fff02); !iso7816.IsStatus(err, iso7816.SwWrongData) {
				t.Fatalf("unknown object: %v", err)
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
			if err := client.PutData(0x5fff02, value); !iso7816.IsStatus(err, iso7816.SwWrongData) {
				t.Fatalf("unknown write: %v", err)
			}
			for _, slot := range legacySlots(tc.neo) {
				tag, _ := yubikey.PublicKeyObjectID(slot)
				if err := client.PutData(tag, value); err != nil {
					t.Fatalf("write %X: %v", tag, err)
				}
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			client, _, _ = selectTestCard(t, dev)
			for _, slot := range legacySlots(tc.neo) {
				tag, _ := yubikey.PublicKeyObjectID(slot)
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
			for _, slot := range legacySlots(tc.neo) {
				tag, _ := yubikey.PublicKeyObjectID(slot)
				if err := client.PutData(tag, []byte{0x53, 0}); err != nil {
					t.Fatalf("clear %X: %v", tag, err)
				}
				if _, err := client.GetData(tag); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("read cleared %X: %v", tag, err)
				}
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
