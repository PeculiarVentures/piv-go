package sim_test

import (
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKey5CredentialFormatOnUpdate(t *testing.T) {
	for _, image := range []string{yubiKey543Image, yubiKey573Image} {
		t.Run(image, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), image, "credential-format")
			client, rt, _ := selectTestCard(t, device)
			if err := client.VerifyPIN(wrongTestPIN); !iso7816.IsStatus(err, 0x63c2) {
				t.Fatalf("wrong current PIN: %v", err)
			}
			if err := client.ChangePUK(wrongTestPUK, nextTestPUK); !iso7816.IsStatus(err, 0x63c2) {
				t.Fatalf("wrong current PUK: %v", err)
			}

			before := device.Info().Revision
			for _, invalid := range []string{"12345", "é12345", "1234\xff56"} {
				if err := client.ChangePIN(kit.PIN(), invalid); !iso7816.IsStatus(err, 0x6985) {
					t.Fatalf("CHANGE PIN accepted an invalid replacement: %v", err)
				}
				if err := client.UnblockPIN(kit.PUK(), invalid); !iso7816.IsStatus(err, 0x6985) {
					t.Fatalf("RESET RETRY COUNTER accepted an invalid replacement: %v", err)
				}
			}
			if err := client.ChangePUK(kit.PUK(), "12345"); !iso7816.IsStatus(err, 0x6985) {
				t.Fatalf("CHANGE PUK accepted a short replacement: %v", err)
			}
			const binaryPUK = "125634\xfe"
			if image == yubiKey573Image {
				for _, invalid := range []string{binaryPUK, "é123456"} {
					if err := client.ChangePUK(kit.PUK(), invalid); !iso7816.IsStatus(err, 0x6985) {
						t.Fatalf("5.7.3 accepted a non-ASCII PUK: %v", err)
					}
				}
			}
			assertYubiKey5Retries(t, rt, piv.PINTypeCard, 3, 2)
			assertYubiKey5Retries(t, rt, piv.PINTypePUK, 3, 2)
			if device.Info().Revision != before {
				t.Fatal("invalid replacements changed persisted state")
			}
			puk := binaryPUK
			if image == yubiKey573Image {
				puk = nextTestPUK
			}
			if err := client.ChangePUK(kit.PUK(), puk); err != nil {
				t.Fatalf("valid PUK change: %v", err)
			}
			if err := client.UnblockPIN(puk, "Mac-46"); err != nil {
				t.Fatalf("valid unblock with previously installed PUK: %v", err)
			}
			if err := client.VerifyPIN("Mac-46"); err != nil {
				t.Fatalf("verify nonnumeric ASCII PIN: %v", err)
			}
		})
	}
}

func TestYubiKey5CredentialFormatOnCreate(t *testing.T) {
	for _, imageID := range []string{yubiKey543Image, yubiKey573Image} {
		t.Run(imageID, func(t *testing.T) {
			image, err := catalog.Builtin().Image(imageID)
			if err != nil {
				t.Fatal(err)
			}
			kit, err := sim.FactoryCredentials(image)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, pin, puk string
			}{
				{"short-pin", "12345", kit.PUK()},
				{"non-ascii-pin", "é12345", kit.PUK()},
				{"short-puk", kit.PIN(), "12345"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					_, err := sim.Create(t.Context(), store.NewMemory(), "invalid-kit", image, sim.NewCredentials(tc.pin, tc.puk, kit.MGM()))
					if !errors.Is(err, sim.ErrInvalidCredentials) {
						t.Fatalf("create accepted an invalid credential kit: %v", err)
					}
				})
			}
			creds := sim.NewCredentials("Pass-8", "125634\xfe", kit.MGM())
			device, err := sim.Create(t.Context(), store.NewMemory(), "binary-puk", image, creds)
			if imageID == yubiKey573Image {
				if !errors.Is(err, sim.ErrInvalidCredentials) {
					t.Fatalf("5.7.3 accepted a non-ASCII PUK: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("5.4.3 rejected a binary PUK: %v", err)
			}
			checkDeviceOnCleanup(t, device)
			client, _, _ := selectTestCard(t, device)
			if err := client.UnblockPIN(creds.PUK(), nextTestPIN); err != nil {
				t.Fatalf("use binary PUK from a custom kit: %v", err)
			}
		})
	}
}

func TestYubiKey5RetryStatusSaturatesAndMetadataStaysExact(t *testing.T) {
	for _, imageID := range []string{yubiKey543Image, yubiKey573Image} {
		t.Run(imageID, func(t *testing.T) {
			image, err := catalog.Builtin().Image(imageID)
			if err != nil {
				t.Fatal(err)
			}
			image.Retries.PIN = &catalog.RetryInit{Max: 256, Left: 17}
			if err := catalog.Builtin().Validate(image); err == nil {
				t.Fatal("catalog accepted more than 255 retries")
			}
			image.Retries.PIN.Max = 255
			image.Retries.PUK = &catalog.RetryInit{Max: 255, Left: 17}
			kit, err := sim.FactoryCredentials(image)
			if err != nil {
				t.Fatal(err)
			}
			repo := store.NewMemory()
			device, err := sim.Create(t.Context(), repo, "full-counters", image, kit)
			if err != nil {
				t.Fatal(err)
			}
			checkDeviceOnCleanup(t, device)
			client, rt, conn := selectTestCard(t, device)
			assertAPDUStatus(t, conn, &iso7816.Command{Ins: 0x20, P2: byte(piv.PINTypeCard), Le: -1}, 0x63cf)

			for _, attempt := range []struct {
				label string
				run   func() error
				kind  piv.PINType
				sw    uint16
				left  int
			}{
				{"verify PIN", func() error { return client.VerifyPIN(wrongTestPIN) }, piv.PINTypeCard, 0x63cf, 16},
				{"change PIN", func() error { return client.ChangePIN(wrongTestPIN, nextTestPIN) }, piv.PINTypeCard, 0x63cf, 15},
				{"verify PIN below 15", func() error { return client.VerifyPIN(wrongTestPIN) }, piv.PINTypeCard, 0x63ce, 14},
				{"change PUK", func() error { return client.ChangePUK(wrongTestPUK, nextTestPUK) }, piv.PINTypePUK, 0x63cf, 16},
				{"unblock PIN", func() error { return client.UnblockPIN(wrongTestPUK, nextTestPIN) }, piv.PINTypePUK, 0x63cf, 15},
				{"unblock PIN below 15", func() error { return client.UnblockPIN(wrongTestPUK, nextTestPIN) }, piv.PINTypePUK, 0x63ce, 14},
			} {
				if err := attempt.run(); !iso7816.IsStatus(err, attempt.sw) {
					t.Fatalf("%s: got %v, want %04X", attempt.label, err, attempt.sw)
				}
				assertYubiKey5Retries(t, rt, attempt.kind, 255, attempt.left)
			}
			if err := client.UnblockPIN(kit.PUK(), nextTestPIN); err != nil {
				t.Fatal(err)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			_, rt, _ = selectTestCard(t, reopenTestCard(t, repo, "full-counters"))
			assertYubiKey5Retries(t, rt, piv.PINTypeCard, 255, 255)
			assertYubiKey5Retries(t, rt, piv.PINTypePUK, 255, 255)
		})
	}
}

func assertYubiKey5Retries(t *testing.T, rt *adapters.Runtime, kind piv.PINType, max, left int) {
	t.Helper()
	status, err := admin.ReadPINStatus(rt, kind)
	if err != nil || status.MaxRetries != max || status.RetriesLeft != left {
		t.Fatalf("status for %02X = %+v (%v), want max %d and left %d", byte(kind), status, err, max, left)
	}
}
