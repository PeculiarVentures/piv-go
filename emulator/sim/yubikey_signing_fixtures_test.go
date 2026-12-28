package sim_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type legacySigningFixture struct {
	slot      piv.Slot
	algorithm byte
}

func TestLegacyYubiKeySigningFixtures(t *testing.T) {
	for _, test := range []struct {
		model    string
		fixtures []legacySigningFixture
	}{
		{
			model: neoModel,
			fixtures: []legacySigningFixture{
				{piv.SlotAuthentication, piv.AlgECCP256},
				{piv.SlotKeyManagement, piv.AlgRSA1024},
				{piv.SlotSignature, piv.AlgRSA2048},
			},
		},
		{
			model: yubiKey4Model,
			fixtures: []legacySigningFixture{
				{piv.SlotCardAuth, piv.AlgRSA1024},
				{piv.SlotAuthentication, piv.AlgECCP256},
				{piv.SlotKeyManagement, piv.AlgECCP384},
				{piv.SlotSignature, piv.AlgRSA2048},
			},
		},
	} {
		t.Run(test.model, func(t *testing.T) {
			repo := store.NewMemory()
			const id = "legacy-signing"
			spec := sim.Spec{Model: test.model, Slots: make(map[piv.Slot]sim.Slot, len(test.fixtures))}
			for _, fixture := range test.fixtures {
				spec.Slots[fixture.slot] = sim.Slot{Key: fixture.algorithm, SyntheticCertificate: true}
			}
			device, kit := createTestCardFromSpec(t, repo, id, spec)
			client, rt, _ := selectTestCard(t, device)
			adapter := rt.Adapter.(*yubikey.Adapter)
			certificates := make(map[piv.Slot][]byte, len(test.fixtures))
			for _, fixture := range test.fixtures {
				t.Run(fixture.slot.String(), func(t *testing.T) {
					der, err := adapter.ReadCertificate(rt.Session, fixture.slot)
					if err != nil {
						t.Fatal(err)
					}
					certificates[fixture.slot] = der
					assertLegacyFixtureSigns(t, device, client, fixture, der, kit.PIN())
				})
			}
			if t.Failed() {
				return
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := reopenTestCard(t, repo, id)
			for _, phase := range []string{"reopen", "restore"} {
				t.Run(phase, func(t *testing.T) {
					if phase == "restore" {
						if err := reopened.RestoreInitial(); err != nil {
							t.Fatal(err)
						}
					}
					client, _, conn := selectTestCard(t, reopened)
					t.Cleanup(func() {
						if err := conn.Close(); err != nil {
							t.Error(err)
						}
					})
					for _, fixture := range test.fixtures {
						der, err := client.ReadCertificate(fixture.slot)
						if err != nil || !bytes.Equal(der, certificates[fixture.slot]) {
							t.Fatalf("slot %s fixture certificate changed: %v", fixture.slot, err)
						}
						if fixture.slot == piv.SlotSignature {
							assertLegacyFixtureSigns(t, reopened, client, fixture, der, kit.PIN())
						}
					}
					if phase == "reopen" {
						if err := client.ChangePIN(kit.PIN(), nextTestPIN); err != nil {
							t.Fatal(err)
						}
					}
				})
			}
		})
	}
}

func assertLegacyFixtureSigns(t *testing.T, device *sim.Device, client *piv.Client, fixture legacySigningFixture, der []byte, pin string) {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("synthetic legacy PIV signing fixture"))
	var opts piv.RSASignOptions = piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256}
	if fixture.slot == piv.SlotSignature {
		opts = piv.RSAPSSOptions{Hash: crypto.SHA256, MGF1Hash: crypto.SHA256, SaltLength: sha256.Size}
	}
	sign := func(client *piv.Client) ([]byte, error) {
		switch public := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			return client.SignRSA(fixture.algorithm, fixture.slot, public, digest[:], opts)
		case *ecdsa.PublicKey:
			return client.SignECDSA(fixture.algorithm, fixture.slot, public, digest[:])
		default:
			t.Fatalf("slot %s unexpected fixture public key type %T", fixture.slot, public)
			return nil, nil
		}
	}
	assertDenied := func() {
		t.Helper()
		if _, err := sign(client); !iso7816.IsStatus(err, 0x6982) {
			t.Fatalf("slot %s signed without fresh PIN verification: %v", fixture.slot, err)
		}
	}
	if fixture.slot == piv.SlotSignature {
		assertDenied()
	}
	before := len(device.Events())
	var signature []byte
	err = client.WithTransaction(t.Context(), func(scoped *piv.Client) error {
		if fixture.slot != piv.SlotCardAuth {
			if err := scoped.VerifyPIN(pin); err != nil {
				return err
			}
		}
		var err error
		signature, err = sign(scoped)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	switch public := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if err := piv.VerifyRSA(public, digest[:], signature, opts); err != nil {
			t.Fatalf("slot %s signature did not verify against its certificate: %v", fixture.slot, err)
		}
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(public, digest[:], signature) {
			t.Fatalf("slot %s signature did not verify against its certificate", fixture.slot)
		}
	}
	if fixture.slot == piv.SlotSignature {
		var frames int
		for _, event := range device.Events()[before:] {
			if event.Class == sim.CommandSign {
				frames++
			}
		}
		if frames != 2 {
			t.Fatalf("expected two RSA-2048 command frames, got %d", frames)
		}
		assertDenied()
	}
}
