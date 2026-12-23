package sim_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	yubiKey543Image = "yubikey5c-nfc-5-4-3-public@1"
	yubiKey573Image = "yubikey5c-nfc-5-7-3-public@1"
)

func TestYubiKey5CredentialAndIdentityReads(t *testing.T) {
	for _, tc := range []struct {
		image     string
		version   string
		canDelete bool
	}{
		{yubiKey543Image, "5.4.3", false},
		{yubiKey573Image, "5.7.3", true},
	} {
		t.Run(tc.version, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), tc.image, "yk5-identity")
			_, rt, conn := selectTestCard(t, device)
			trace := recordYubiKeyAPDUs(rt, conn)
			for _, item := range []struct {
				kind piv.PINType
				ref  byte
			}{{piv.PINTypeCard, 0x80}, {piv.PINTypePUK, 0x81}} {
				status, err := admin.ReadPINStatus(rt, item.kind)
				if err != nil || status.Verified || status.Blocked || status.DefaultState != piv.DefaultFactory ||
					status.RetriesLeft != 3 || status.MaxRetries != 3 {
					t.Fatalf("credential %02X: %+v (%v)", item.ref, status, err)
				}
				trace.check(t, []byte{0, 0xf7, 0, item.ref})
			}
			identity, err := adapters.ReadTokenIdentity(rt)
			if err != nil || identity.SerialError != nil || len(identity.SerialNumber) != 4 ||
				binary.BigEndian.Uint32(identity.SerialNumber) != device.Info().Serial {
				t.Fatalf("identity from PIV: %+v (%v)", identity, err)
			}
			trace.check(t, []byte{0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0}, []byte{0, 0xf8, 0, 0})

			adapter := rt.Adapter.(*yubikey.Adapter)
			otpVersion, err := adapter.OTPStatusVersion(rt.Session)
			if err != nil || otpVersion != tc.version {
				t.Fatalf("OTP version = %q (%v), want %q", otpVersion, err, tc.version)
			}
			if supported, err := adapter.SupportsDeleteKey(rt.Session); err != nil || supported != tc.canDelete {
				t.Fatalf("native deletion capability = %t (%v), want %t", supported, err, tc.canDelete)
			}
			if err := admin.ChangePUK(rt, wrongTestPUK, nextTestPUK); err == nil {
				t.Fatal("wrong PUK accepted")
			}
			status, err := admin.ReadPINStatus(rt, piv.PINTypePUK)
			if err != nil || status.RetriesLeft != 2 || testPINRemaining(t, rt) != 3 {
				t.Fatalf("wrong PUK did not leave independent counters: %+v (%v)", status, err)
			}
			if err := admin.ChangePUK(rt, kit.PUK(), nextTestPUK); err != nil {
				t.Fatalf("valid PUK after refusal: %v", err)
			}
			if err := admin.UnblockPIN(rt, nextTestPUK, nextTestPIN); err != nil {
				t.Fatalf("PIN unblock with rotated PUK: %v", err)
			}
			if err := rt.Session.Client.VerifyPIN(nextTestPIN); err != nil {
				t.Fatalf("verify new PIN: %v", err)
			}
		})
	}
}

func TestYubiKey5KeyGenerationAcrossVersions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		algorithm byte
	}{
		{"rsa3072", piv.AlgRSA3072},
		{"rsa4096", piv.AlgRSA4096},
		{"ed25519", piv.AlgEd25519},
		{"x25519", piv.AlgX25519},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			legacy, kit := createTestCard(t, store.NewMemory(), yubiKey543Image, "old-algorithm")
			_, rt, _ := selectTestCard(t, legacy)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter := rt.Adapter.(*yubikey.Adapter)
			if _, err := adapter.GenerateKey(rt.Session, piv.SlotAuthentication, tc.algorithm, 0, 0); !errors.Is(err, yubikey.ErrKeyMutationUnsupported) {
				t.Fatalf("5.4.3 algorithm = %v, want preflight rejection", err)
			}

			modern, kit := createTestCard(t, store.NewMemory(), yubiKey573Image, "new-algorithm")
			_, rt, _ = selectTestCard(t, modern)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter = rt.Adapter.(*yubikey.Adapter)
			key, err := adapter.GenerateKey(rt.Session, piv.SlotAuthentication, tc.algorithm, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			if algorithm, err := piv.PublicKeyAlgorithm(key); err != nil || algorithm != tc.algorithm {
				t.Fatalf("generation returned algorithm %02X (%v), want %02X", algorithm, err, tc.algorithm)
			}
			view, err := slots.DescribeSlot(rt, piv.SlotAuthentication)
			if err != nil || view.KeyState != adapters.SlotStatePresent ||
				view.PublicKeySource != adapters.PublicKeySourceMetadata || view.PublicKeyError != nil {
				t.Fatalf("metadata after generation: %+v (%v)", view, err)
			}
			if !piv.PublicKeysEqual(view.PublicKey, key) {
				t.Fatal("key metadata does not match the generated public key")
			}
		})
	}
}

func TestYubiKey5NativeDeletionAndPersistedPublicCleanup(t *testing.T) {
	for _, test := range []struct {
		image   string
		backend string
	}{
		{yubiKey543Image, "memory"},
		{yubiKey573Image, "memory"},
		{yubiKey573Image, "filesystem"},
	} {
		t.Run(test.image+"/"+test.backend, func(t *testing.T) {
			repo := consumerRepository(t, test.backend)
			device, kit := createTestCard(t, repo, test.image, "yk5-deletion")
			client, rt, conn := selectTestCard(t, device)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter := rt.Adapter.(*yubikey.Adapter)
			const slot = piv.SlotAuthentication
			if _, err := adapter.GenerateKey(rt.Session, slot, piv.AlgECCP256, 0, 0); err != nil {
				t.Fatal(err)
			}
			if test.image == yubiKey543Image {
				if _, err := adapter.DeleteKeyWithResult(rt.Session, slot); !errors.Is(err, yubikey.ErrKeyDeletionUnsupported) {
					t.Fatalf("5.4.3 native deletion: %v", err)
				}
				view, err := slots.DescribeSlot(rt, slot)
				if err != nil || view.KeyState != adapters.SlotStatePresent {
					t.Fatalf("key after unsupported deletion: %+v (%v)", view, err)
				}
				return
			}

			result, err := adapter.DeleteKeyWithResult(rt.Session, slot)
			if err != nil || result.Outcome != adapters.KeyDeletionPhysical {
				t.Fatalf("SDK native deletion: %+v (%v)", result, err)
			}
			if _, err := adapter.GenerateKey(rt.Session, slot, piv.AlgECCP256, 0, 0); err != nil {
				t.Fatal(err)
			}
			cert, ok := catalog.Builtin().Artifact("certificate-synthetic@1")
			if !ok {
				t.Fatal("missing synthetic certificate")
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES192, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			if err := client.PutCertificate(slot, cert.Data); err != nil {
				t.Fatal(err)
			}
			if err := client.Select(); err != nil {
				t.Fatal(err)
			}
			deleteAPDU := &iso7816.Command{Ins: 0xf6, P1: 0xff, P2: byte(slot), Le: -1}
			assertAPDUStatus(t, conn, deleteAPDU, 0x6982)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES192, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			if test.backend == "filesystem" {
				if err := device.InjectFault(sim.Fault{Class: sim.CommandDeleteKey, Point: sim.FaultDropAfterCommit, Occurrence: 1}); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Transmit(deleteAPDU.Bytes()); !errors.Is(err, sim.ErrTransport) {
					t.Fatalf("delete with lost response: %v", err)
				}
			} else {
				assertAPDUStatus(t, conn, deleteAPDU, 0x9000)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := reopenTestCard(t, repo, "yk5-deletion")
			_, rt, _ = selectTestCard(t, reopened)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter = rt.Adapter.(*yubikey.Adapter)
			view, err := slots.DescribeSlot(rt, slot)
			if err != nil || view.KeyState != adapters.SlotStateAbsent || !view.CertPresent {
				t.Fatalf("after native deletion, want absent key and remaining certificate: %+v (%v)", view, err)
			}
			result, err = adapter.DeleteKeyWithResult(rt.Session, slot)
			if err != nil || result.Outcome != adapters.KeyDeletionPublicCleaned {
				t.Fatalf("SDK cleanup after native deletion: %+v (%v)", result, err)
			}
			if result, err := adapter.DeleteKeyWithResult(rt.Session, slot); err != nil || result.Outcome != adapters.KeyDeletionAlreadyAbsent {
				t.Fatalf("repeated deletion: %+v (%v)", result, err)
			}
		})
	}
}
