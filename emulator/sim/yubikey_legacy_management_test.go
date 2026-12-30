package sim_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestLegacyYubiKeyManagedManagementKeyRotation(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model} {
		for _, backend := range []string{"memory", "filesystem"} {
			t.Run(model+"/"+backend, func(t *testing.T) {
				repo := consumerRepository(t, backend)
				const id = "legacy-management-rotation"
				device, kit := createTestCard(t, repo, model, id)
				client, runtime, conn := selectTestCard(t, device)
				adapter := runtime.Adapter.(*yubikey.Adapter)
				adapters.WithManagementCredentials(0, kit.MGM())(runtime.Session)
				originalInfo := device.Info()
				first := legacyManagementTestKey(0x29)
				second := legacyManagementTestKey(0x61)
				if err := adapter.ChangeManagementKey(runtime.Session, piv.Alg3DES, first); err != nil {
					t.Fatalf("managed 3DES rotation: %v", err)
				}
				if runtime.Session.ManagementAlgorithm != piv.Alg3DES || !bytes.Equal(runtime.Session.ManagementKey, first) {
					t.Fatal("verified rotation did not update session management credentials")
				}
				if device.Info().Revision != originalInfo.Revision+1 {
					t.Fatal("management-key rotation did not publish exactly one change")
				}
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				client, runtime, _ = selectTestCard(t, device)
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("old management key after reconnecting: %v", err)
				}
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, first); err != nil {
					t.Fatalf("new management key after reconnecting: %v", err)
				}
				adapters.WithManagementCredentials(0, first)(runtime.Session)
				if err := adapter.ChangeManagementKey(runtime.Session, 0, second); err != nil {
					t.Fatalf("managed rotation with inferred 3DES algorithm: %v", err)
				}
				if runtime.Session.ManagementAlgorithm != piv.Alg3DES || !bytes.Equal(runtime.Session.ManagementKey, second) {
					t.Fatal("inferred rotation did not publish verified session credentials")
				}
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}
				device = reopenTestCard(t, repo, id)
				client, runtime, conn = selectTestCard(t, device)
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, first); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("retired management key after reopening: %v", err)
				}
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, second); err != nil {
					t.Fatalf("active management key after reopening: %v", err)
				}
				if got := device.Info(); got.Model != originalInfo.Model || got.ReaderID != originalInfo.ReaderID || got.Serial != originalInfo.Serial || got.Revision != originalInfo.Revision+2 {
					t.Fatalf("unexpected card identity or revision after rotation: %+v", got)
				}
				adapters.WithManagementCredentials(piv.Alg3DES, kit.MGM())(runtime.Session)
				before := device.Info().Revision
				if err := adapter.ChangeManagementKey(runtime.Session, piv.Alg3DES, first); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("rotation with retired current key: %v", err)
				}
				if !bytes.Equal(runtime.Session.ManagementKey, kit.MGM()) || device.Info().Revision != before {
					t.Fatal("rejected rotation changed session credentials or persisted state")
				}
				adapters.WithManagementCredentials(piv.Alg3DES, second)(runtime.Session)
				if err := adapter.ChangeManagementKey(runtime.Session, piv.AlgAES128, bytes.Repeat([]byte{0x7a}, 16)); !errors.Is(err, yubikey.ErrAESManagementKeyRequiresNewerFirmware) {
					t.Fatalf("legacy AES rotation: %v", err)
				}
				if !bytes.Equal(runtime.Session.ManagementKey, second) || device.Info().Revision != before {
					t.Fatal("unsupported algorithm changed session credentials or persisted state")
				}
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, second); err != nil {
					t.Fatalf("active key after refused rotations: %v", err)
				}
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				if err := device.RestoreInitial(); err != nil {
					t.Fatal(err)
				}
				client, _, _ = selectTestCard(t, device)
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
					t.Fatalf("initial management key after restore: %v", err)
				}
			})
		}
	}
}

func legacyManagementTestKey(start byte) []byte {
	key := make([]byte, 24)
	for i := range key {
		key[i] = start + byte(i)
	}
	return key
}

func TestLegacyYubiKeyRawManagementKeyRotation(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model} {
		t.Run(model, func(t *testing.T) {
			device, kit := createCard(t, consumerRepository(t, "memory"), model)
			_, client := selectedCard(t, device)
			first := legacyManagementTestKey(0x39)
			second := legacyManagementTestKey(0x71)
			set := legacyManagementCommand(piv.Alg3DES, first)
			before := device.Info().Revision
			assertLifecycleStatus(t, client, set, iso7816.SwSecurityNotSatisfied)
			if device.Info().Revision != before {
				t.Fatal("unauthenticated SET MANAGEMENT KEY changed persisted state")
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			assertLifecycleStatus(t, client, set, iso7816.SwSuccess)
			// The measured legacy cards retain management authorization after SET.
			assertLifecycleStatus(t, client, set, iso7816.SwSuccess)
			set = legacyManagementCommand(piv.Alg3DES, second)
			set.Le = 256
			assertLifecycleStatus(t, client, set, iso7816.SwSuccess)
			if err := client.Select(); err != nil {
				t.Fatal(err)
			}
			assertLifecycleStatus(t, client, legacyManagementCommand(piv.Alg3DES, first), iso7816.SwSecurityNotSatisfied)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, first); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("old key after raw replacement: %v", err)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, second); err != nil {
				t.Fatalf("new key after raw replacement: %v", err)
			}
			assertLegacyRejectedManagementRotations(t, client, device, first, second)
			want := uint16(iso7816.SwWrongData)
			if model == neoModel {
				want = 0x6b00
			}
			for _, algorithm := range []byte{piv.AlgAES128, piv.AlgAES192, piv.AlgAES256} {
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0x87, P1: algorithm, P2: 0x9b, Data: iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x81, nil)), Le: -1}, want)
				assertLifecycleStatus(t, client, legacyManagementCommand(piv.Alg3DES, second), iso7816.SwSuccess)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, first); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("wrong 3DES key after unsupported auth: %v", err)
			}
			assertLifecycleStatus(t, client, legacyManagementCommand(piv.Alg3DES, second), iso7816.SwSecurityNotSatisfied)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, second); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func legacyManagementCommand(algorithm byte, key []byte) *iso7816.Command {
	return &iso7816.Command{
		Ins: 0xff, P1: 0xff, P2: 0xff, Le: -1,
		Data: append([]byte{algorithm}, iso7816.EncodeTLV(0x9b, key)...),
	}
}

func assertLegacyRejectedManagementRotations(t *testing.T, client *piv.Client, device *sim.Device, proposed, active []byte) {
	t.Helper()
	wrongTag := legacyManagementCommand(piv.Alg3DES, proposed)
	wrongTag.Data[1] = 0x9a
	wrongP2 := legacyManagementCommand(piv.Alg3DES, proposed)
	wrongP2.P2 = 0
	for _, tc := range []struct {
		name    string
		command *iso7816.Command
	}{
		{"AES-128", legacyManagementCommand(piv.AlgAES128, bytes.Repeat([]byte{0xa3}, 16))},
		{"AES-192", legacyManagementCommand(piv.AlgAES192, bytes.Repeat([]byte{0xa3}, 24))},
		{"AES-256", legacyManagementCommand(piv.AlgAES256, bytes.Repeat([]byte{0xa3}, 32))},
		{"wrong tag", wrongTag},
		{"wrong length", legacyManagementCommand(piv.Alg3DES, proposed[:23])},
		{"empty data", &iso7816.Command{Ins: 0xff, P1: 0xff, P2: 0xff, Le: -1}},
		{"wrong P2", wrongP2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := client.Select(); err != nil {
				t.Fatal(err)
			}
			before := device.Info().Revision
			assertLifecycleStatus(t, client, tc.command, iso7816.SwWrongData)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, active); err != nil {
				t.Fatal(err)
			}
			assertLifecycleStatus(t, client, tc.command, iso7816.SwWrongData)
			if device.Info().Revision != before {
				t.Fatal("rejected raw rotation changed persisted state")
			}
			// An invalid SET retains the management authorization on both cards.
			assertLifecycleStatus(t, client, legacyManagementCommand(piv.Alg3DES, active), iso7816.SwSuccess)
		})
	}
}
