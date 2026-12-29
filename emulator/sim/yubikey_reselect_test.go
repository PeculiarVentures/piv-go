package sim_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKey543ReselectPreservesPINAuthorization(t *testing.T) {
	for _, boundary := range []string{"PIV", "PIV without Le", "OTP", "Management", "card reset"} {
		t.Run(boundary, func(t *testing.T) {
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "reselect-pin", sim.Spec{
				Model: yubiKey543Model,
				Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
			})
			_, client := selectedCard(t, device)
			certificate, err := client.ReadCertificate(piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := x509.ParseCertificate(certificate)
			if err != nil {
				t.Fatal(err)
			}
			public := parsed.PublicKey.(*ecdsa.PublicKey)
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			revision := device.Info().Revision
			client = applyYubiKey543SelectionBoundary(t, device, client, boundary)
			want := uint16(iso7816.SwSecurityNotSatisfied)
			if boundary == "PIV" || boundary == "PIV without Le" {
				want = iso7816.SwFileNotFound
			}
			if _, err := client.GetData(0x5fc109); !iso7816.IsStatus(err, want) {
				t.Fatalf("protected read after %s: %v, want %04X", boundary, err, want)
			}
			digest := sha256.Sum256([]byte("YubiKey repeated PIV SELECT"))
			if want == iso7816.SwFileNotFound {
				assertP256Signature(t, client, piv.SlotAuthentication, public, digest)
			} else if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, public, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("signature after %s: %v", boundary, err)
			}
			if err := client.PutData(piv.ObjectCHUID, []byte{0x53, 1, 0x41}); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("PIN verification authorized management write: %v", err)
			}
			if device.Info().Revision != revision {
				t.Fatal("selection, reads or signatures changed persistent state")
			}
		})
	}
}

func TestYubiKey543ReselectPreservesManagementAuthorization(t *testing.T) {
	for _, boundary := range []string{"PIV", "PIV without Le", "OTP", "Management", "card reset"} {
		t.Run(boundary, func(t *testing.T) {
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "reselect-management", sim.Spec{
				Model: yubiKey543Model, Objects: map[uint][]byte{piv.ObjectCHUID: {0x53, 1, 0x42}},
			})
			_, client := selectedCard(t, device)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			client = applyYubiKey543SelectionBoundary(t, device, client, boundary)
			if _, err := client.GetData(0x5fc109); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("management authentication authorized protected read: %v", err)
			}
			before := []byte{0x53, 1, 0x42}
			value := []byte{0x53, 1, 0x43}
			err := client.PutData(piv.ObjectCHUID, value)
			if boundary == "PIV" || boundary == "PIV without Le" {
				if err != nil {
					t.Fatalf("write after %s: %v", boundary, err)
				}
				before = value
			} else if !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("write after %s: %v", boundary, err)
			}
			if got, err := client.GetData(piv.ObjectCHUID); err != nil || !bytes.Equal(got, before) {
				t.Fatalf("CHUID after %s = %X (%v), want %X", boundary, got, err, before)
			}
		})
	}
}

func applyYubiKey543SelectionBoundary(t *testing.T, device *sim.Device, client *piv.Client, boundary string) *piv.Client {
	t.Helper()
	switch boundary {
	case "OTP":
		assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xa4, P1: 4, Data: neoOTPAID, Le: 256}, iso7816.SwSuccess)
	case "Management":
		assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
	case "card reset":
		if err := device.Reinsert(); err != nil {
			t.Fatal(err)
		}
		_, client = selectedCard(t, device)
	}
	le := 256
	if boundary == "PIV without Le" {
		le = -1
	}
	assertLifecycleStatus(t, client, &iso7816.Command{
		Ins: 0xa4, P1: 4, Data: []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}, Le: le,
	}, iso7816.SwSuccess)
	return client
}

func TestYubiKey543SelectPreservesPINAlwaysWhilePIVIsSelected(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), yubiKey543Model, "reselect-pin-always")
	client, runtime, _ := selectTestCard(t, device)
	adapters.WithManagementCredentials(0, kit.MGM())(runtime.Session)
	public, err := runtime.Adapter.(*yubikey.Adapter).GenerateKey(runtime.Session, piv.SlotSignature, piv.AlgECCP256, piv.PinPolicyAlways, piv.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("PIN Always SELECT boundary"))
	key := public.(*ecdsa.PublicKey)
	type step struct {
		command *iso7816.Command
		status  uint16
	}
	selectPIV := step{&iso7816.Command{
		Ins: 0xa4, P1: 4, Data: []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}, Le: 256,
	}, iso7816.SwSuccess}
	selectUnknown := step{&iso7816.Command{
		Ins: 0xa4, P1: 4, Data: []byte{0xa0, 0, 0, 0, 0}, Le: 256,
	}, iso7816.SwFileNotFound}
	getVersion := step{&iso7816.Command{Ins: 0xfd, Le: 256}, iso7816.SwSuccess}
	for _, tc := range []struct {
		name                  string
		steps                 []step
		firstSignatureAllowed bool
	}{
		{"reselect PIV", []step{selectPIV}, true},
		{"reselect PIV twice", []step{selectPIV, selectPIV}, true},
		{"select unknown AID", []step{selectUnknown}, true},
		{"get version then reselect PIV", []step{getVersion, selectPIV}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			for _, action := range tc.steps {
				assertLifecycleStatus(t, client, action.command, action.status)
			}
			if tc.firstSignatureAllowed {
				assertP256Signature(t, client, piv.SlotSignature, key, digest)
			} else if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotSignature, key, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("signature after consumed PIN Always verification: %v", err)
			}
			if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotSignature, key, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("second signature without new PIN verification: %v", err)
			}
		})
	}
}

// Other firmware retains its existing selection behavior pending qualification.
func TestYubiKey543ReselectLeavesOtherProfilesUnchanged(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey573Model, yubiKey574Model} {
		t.Run(model, func(t *testing.T) {
			device, kit := createCard(t, store.NewMemory(), model)
			_, client := selectedCard(t, device)
			algorithm := byte(piv.Alg3DES)
			if model == yubiKey573Model || model == yubiKey574Model {
				algorithm = piv.AlgAES192
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(algorithm, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			client = applyYubiKey543SelectionBoundary(t, device, client, "PIV")
			if err := client.PutData(piv.ObjectCertPIVAuth, []byte{0x53, 0}); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("reselection changed management authorization on %s: %v", model, err)
			}
		})
	}
}
