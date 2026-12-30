package sim_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/vendors"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func touchSigningCard(t *testing.T, model string, policy, touch byte, options ...sim.Option) (*sim.Device, *piv.Client, *ecdsa.PublicKey, *sim.Conn) {
	t.Helper()
	device, err := sim.Create(t.Context(), store.NewMemory(), "touch-signing", sim.Spec{Model: model}, nil, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Error(err)
		}
	})
	conn, client := selectedCard(t, device)
	kit, err := sim.FactoryCredentials(model)
	if err != nil {
		t.Fatal(err)
	}
	algorithm := byte(piv.Alg3DES)
	if model == yubiKey573Model || model == yubiKey574Model {
		algorithm = piv.AlgAES192
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(algorithm, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	key, err := client.GenerateKeyPairWithPolicies(piv.SlotAuthentication, piv.AlgECCP256, policy, touch)
	if err != nil {
		t.Fatal(err)
	}
	return device, client, key.(*ecdsa.PublicKey), conn
}

func touchSign(t *testing.T, client *piv.Client, public *ecdsa.PublicKey, status uint16) {
	t.Helper()
	digest := sha256.Sum256([]byte("touch policy signature"))
	if status == iso7816.SwSuccess {
		assertP256Signature(t, client, piv.SlotAuthentication, public, digest)
		return
	}
	if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, public, digest[:]); !iso7816.IsStatus(err, status) {
		t.Fatalf("touch-protected signature = %v, want %04X", err, status)
	}
}

func TestYubiKeyTouchAlwaysRequiresEachPresence(t *testing.T) {
	for _, model := range []string{yubiKey4Model, yubiKey543Model, yubiKey573Model, yubiKey574Model} {
		t.Run(model, func(t *testing.T) {
			device, client, public, _ := touchSigningCard(t, model, piv.PinPolicyNever, piv.TouchPolicyAlways)
			revision := device.Info().Revision
			touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, public, iso7816.SwSuccess)
			touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
			if device.Info().Revision != revision {
				t.Fatal("touch changed persisted state")
			}
		})
	}
}

func TestYubiKeyTouchStillRequiresPIN(t *testing.T) {
	for _, policy := range []byte{piv.PinPolicyOnce, piv.PinPolicyAlways} {
		t.Run(string(rune('0'+policy)), func(t *testing.T) {
			device, client, public, _ := touchSigningCard(t, yubiKey543Model, policy, piv.TouchPolicyAlways)
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
			if err := client.VerifyPIN("123456"); err != nil {
				t.Fatal(err)
			}
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, public, iso7816.SwSuccess)
			if policy == piv.PinPolicyAlways {
				touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
				if err := client.VerifyPIN("123456"); err != nil {
					t.Fatal(err)
				}
			}
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, public, iso7816.SwSuccess)
		})
	}
}

func TestYubiKeyTouchTimeoutPreservesPINAlways(t *testing.T) {
	for _, model := range []string{yubiKey4Model, yubiKey543Model} {
		t.Run(model, func(t *testing.T) {
			device, client, public, _ := touchSigningCard(t, model, piv.PinPolicyAlways, piv.TouchPolicyAlways)
			if err := client.VerifyPIN("123456"); err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
			touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, public, iso7816.SwSuccess)
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
		})
	}
}

func TestYubiKeyCachedTouchExpiresAndResets(t *testing.T) {
	now := time.Unix(1700000000, 0)
	device, client, public, conn := touchSigningCard(t, yubiKey543Model, piv.PinPolicyNever, piv.TouchPolicyCached, sim.WithClock(func() time.Time { return now }))
	touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
	if err := device.Touch(); err != nil {
		t.Fatal(err)
	}
	touchSign(t, client, public, iso7816.SwSuccess)
	other, err := client.GenerateKeyPairWithPolicies(piv.SlotKeyManagement, piv.AlgECCP256, piv.PinPolicyNever, piv.TouchPolicyCached)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("device-wide cached touch"))
	assertP256Signature(t, client, piv.SlotKeyManagement, other.(*ecdsa.PublicKey), digest)
	now = now.Add(14 * time.Second)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	_, client = selectedCard(t, device)
	touchSign(t, client, public, iso7816.SwSuccess)
	now = now.Add(time.Second)
	touchSign(t, client, public, iso7816.SwSuccess)
	now = now.Add(time.Nanosecond)
	touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
	if err := device.Touch(); err != nil {
		t.Fatal(err)
	}
	touchSign(t, client, public, iso7816.SwSuccess)
	if err := device.Reinsert(); err != nil {
		t.Fatal(err)
	}
	_, client = selectedCard(t, device)
	touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
}

func TestYubiKeyTouchHandlerCachesPresence(t *testing.T) {
	calls := 0
	handler := func(request sim.TouchRequest) bool {
		calls++
		if request.Reference != byte(piv.SlotAuthentication) || request.Policy != piv.TouchPolicyCached {
			t.Fatalf("touch request = %+v", request)
		}
		return true
	}
	device, client, public, _ := touchSigningCard(t, yubiKey543Model, piv.PinPolicyNever, piv.TouchPolicyCached, sim.WithTouchHandler(handler))
	touchSign(t, client, public, iso7816.SwSuccess)
	touchSign(t, client, public, iso7816.SwSuccess)
	if calls != 1 {
		t.Fatalf("touch handler calls = %d, want 1", calls)
	}
	if err := device.Reinsert(); err != nil {
		t.Fatal(err)
	}
	_, client = selectedCard(t, device)
	if err := client.VerifyPIN("123456"); err != nil {
		t.Fatal(err)
	}
	touchSign(t, client, public, iso7816.SwSuccess)
	if calls != 2 {
		t.Fatalf("touch handler calls after reset = %d, want 2", calls)
	}
}

func TestYubiKeyNeverDoesNotConsumeQueuedTouch(t *testing.T) {
	device, client, public, _ := touchSigningCard(t, yubiKey543Model, piv.PinPolicyNever, piv.TouchPolicyNever)
	if err := device.Touch(); err != nil {
		t.Fatal(err)
	}
	touchSign(t, client, public, iso7816.SwSuccess)
	key, err := client.GenerateKeyPairWithPolicies(piv.SlotAuthentication, piv.AlgECCP256, piv.PinPolicyNever, piv.TouchPolicyAlways)
	if err != nil {
		t.Fatal(err)
	}
	touchSign(t, client, key.(*ecdsa.PublicKey), iso7816.SwSuccess)
	touchSign(t, client, key.(*ecdsa.PublicKey), iso7816.SwSecurityNotSatisfied)
}

func TestYubiKey4ManagementTouchRotationPersists(t *testing.T) {
	repo := store.NewMemory()
	kit, err := sim.FactoryCredentials(yubiKey4Model)
	if err != nil {
		t.Fatal(err)
	}
	touches := 0
	handler := func(request sim.TouchRequest) bool {
		touches++
		if request.Reference != byte(piv.SlotManagement) || request.Policy != piv.TouchPolicyAlways {
			t.Fatalf("management touch request = %+v", request)
		}
		return true
	}
	device, err := sim.Create(t.Context(), repo, "management-touch", sim.Spec{Model: yubiKey4Model}, nil, sim.WithTouchHandler(handler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Error(err)
		}
	})
	_, client := selectedCard(t, device)
	newKey := bytes.Repeat([]byte{0xa7}, 24)
	adapter := yubikey.NewAdapter()
	session := adapters.NewSession(client, adapters.WithManagementCredentials(piv.Alg3DES, kit.MGM()))
	if err := adapter.ChangeManagementKeyWithTouch(session, piv.Alg3DES, newKey, true); err != nil {
		t.Fatal(err)
	}
	if touches != 1 {
		t.Fatalf("touches during managed rotation = %d, want 1", touches)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("previous management key accepted after touch: %v", err)
	}
	if touches != 2 {
		t.Fatalf("touches after a wrong management key = %d, want 2", touches)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device, err = sim.Open(t.Context(), repo, "management-touch")
	if err != nil {
		t.Fatal(err)
	}
	_, client = selectedCard(t, device)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, newKey); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("touch-protected authentication without touch = %v", err)
	}
	if err := device.Touch(); err != nil {
		t.Fatal(err)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("previous management key accepted: %v", err)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, newKey); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("correct key reused the touch consumed by the wrong key: %v", err)
	}
	session = adapters.NewSession(client, adapters.WithManagementCredentials(piv.Alg3DES, newKey))
	if err := device.Touch(); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ChangeManagementKeyWithTouch(session, piv.Alg3DES, kit.MGM(), false); err != nil {
		t.Fatalf("restore no-touch policy: %v", err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device, err = sim.Open(t.Context(), repo, "management-touch")
	if err != nil {
		t.Fatal(err)
	}
	_, client = selectedCard(t, device)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatalf("no-touch policy after reopen: %v", err)
	}
}

func TestYubiKey543ManagementTouchRotationMetadata(t *testing.T) {
	for _, algorithm := range []byte{piv.Alg3DES, piv.AlgAES192} {
		t.Run(fmt.Sprintf("%02X", algorithm), func(t *testing.T) {
			const id = "management-touch-metadata"
			repo := store.NewMemory()
			device, kit := createTestCard(t, repo, yubiKey543Model, id)
			_, client := selectedCard(t, device)
			metadata := &iso7816.Command{Ins: 0xf7, P2: 0x9b, Le: -1}
			checkMetadata := func(algorithm, touch, factory byte) {
				t.Helper()
				want := []byte{1, 1, algorithm, 2, 2, 0, touch, 5, 1, factory}
				if got := assertLifecycleStatus(t, client, metadata, iso7816.SwSuccess); !bytes.Equal(got, want) {
					t.Fatalf("management metadata = %X, want %X", got, want)
				}
			}
			checkMetadata(piv.Alg3DES, piv.TouchPolicyNever, 1)
			adapter := yubikey.NewAdapter()
			session := adapters.NewSession(client, adapters.WithManagementCredentials(piv.Alg3DES, kit.MGM()))
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			if err := adapter.ChangeManagementKeyWithTouch(session, algorithm, kit.MGM(), true); err != nil {
				t.Fatal(err)
			}
			checkMetadata(algorithm, piv.TouchPolicyAlways, 0)
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			_, client = selectedCard(t, device)
			checkMetadata(algorithm, piv.TouchPolicyAlways, 0)
			if err := client.AuthenticateManagementKeyWithAlgorithm(algorithm, kit.MGM()); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("management authentication without touch = %v", err)
			}
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			session = adapters.NewSession(client, adapters.WithManagementCredentials(algorithm, kit.MGM()))
			if err := adapter.ChangeManagementKeyWithTouch(session, algorithm, kit.MGM(), false); err != nil {
				t.Fatalf("restore no-touch policy: %v", err)
			}
			factory := byte(0)
			if algorithm == piv.Alg3DES {
				factory = 1
			}
			checkMetadata(algorithm, piv.TouchPolicyNever, factory)
		})
	}
}

func TestYubiKey4TouchRotationReportsUnverifiedWrite(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), yubiKey4Model, "unverified-touch-rotation")
	_, client := selectedCard(t, device)
	newKey := bytes.Repeat([]byte{0xa7}, 24)
	adapter := yubikey.NewAdapter()
	session := adapters.NewSession(client, adapters.WithManagementCredentials(piv.Alg3DES, kit.MGM()))
	before := device.Info().Revision
	err := adapter.ChangeManagementKeyWithTouch(session, piv.Alg3DES, newKey, true)
	var mutation *adapters.ManagementKeyMutationError
	if !errors.As(err, &mutation) || mutation.Stage != "verification" || mutation.Verified {
		t.Fatalf("rotation without touch = %v", err)
	}
	if device.Info().Revision != before+1 {
		t.Fatal("touch-required key was not stored before verification")
	}
	if err := device.Touch(); err != nil {
		t.Fatal(err)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, newKey); err != nil {
		t.Fatalf("stored key after failed verification: %v", err)
	}
}

func TestYubiKey4RequestsTouchBeforePIN(t *testing.T) {
	device, client, public, _ := touchSigningCard(t, yubiKey4Model, piv.PinPolicyOnce, piv.TouchPolicyAlways)
	if err := device.Touch(); err != nil {
		t.Fatal(err)
	}
	touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
	if err := client.VerifyPIN("123456"); err != nil {
		t.Fatal(err)
	}
	touchSign(t, client, public, iso7816.SwSecurityNotSatisfied)
	if err := device.Touch(); err != nil {
		t.Fatal(err)
	}
	touchSign(t, client, public, iso7816.SwSuccess)
}

func TestYubiKey4RejectsCachedGenerationAndImport(t *testing.T) {
	device, client, public, _ := touchSigningCard(t, yubiKey4Model, piv.PinPolicyNever, piv.TouchPolicyNever)
	revision := device.Info().Revision
	if _, err := client.GenerateKeyPairWithPolicies(piv.SlotAuthentication, piv.AlgECCP256, piv.PinPolicyNever, piv.TouchPolicyCached); !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("Cached generation on 4.2.8 = %v", err)
	}
	if err := client.ImportKey(piv.SlotAuthentication, piv.AlgECCP256, lifecycleP256Key(t), piv.PinPolicyNever, piv.TouchPolicyCached); !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("Cached import on 4.2.8 = %v", err)
	}
	if device.Info().Revision != revision {
		t.Fatal("refused Cached policies changed persisted state")
	}
	touchSign(t, client, public, iso7816.SwSuccess)
}

func TestYubiKey574TouchX25519Agreement(t *testing.T) {
	for _, policy := range []byte{piv.TouchPolicyAlways, piv.TouchPolicyCached} {
		t.Run(fmt.Sprintf("%02X", policy), func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), yubiKey574Model, "x25519-touch")
			_, client := selectedCard(t, device)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES192, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			private, public := yubiKey574ImportKey(t, piv.AlgX25519)
			if err := client.ImportKey(yubiKey574Slot, piv.AlgX25519, private, piv.PinPolicyOnce, policy); err != nil {
				t.Fatal(err)
			}
			hostKey, hostPublic := yubiKey574ImportKey(t, piv.AlgX25519)
			want, err := hostKey.(*ecdh.PrivateKey).ECDH(public.(*ecdh.PublicKey))
			if err != nil {
				t.Fatal(err)
			}
			peer := hostPublic.(*ecdh.PublicKey).Bytes()
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			if _, err := client.CalculateSecret(yubiKey574Slot, peer); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("agreement without touch = %v", err)
			}
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			if got, err := client.CalculateSecret(yubiKey574Slot, peer); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("agreement after touch: %v", err)
			}
			got, err := client.CalculateSecret(yubiKey574Slot, peer)
			if policy == piv.TouchPolicyCached {
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("agreement using cached touch: %v", err)
				}
			} else if !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("agreement reused an Always touch: %v", err)
			}
		})
	}
}

func TestNEOIgnoresGenerationTouchPolicies(t *testing.T) {
	for _, policy := range []byte{piv.TouchPolicyAlways, piv.TouchPolicyCached} {
		t.Run(fmt.Sprintf("%02X", policy), func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), neoModel, "neo-ignored-touch")
			_, client := selectedCard(t, device)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			key, err := client.GenerateKeyPairWithPolicies(piv.SlotAuthentication, piv.AlgECCP256, piv.PinPolicyDefault, policy)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, key.(*ecdsa.PublicKey), iso7816.SwSuccess)
		})
	}
}

func TestNEOReopensEarlierStoredTouchPolicy(t *testing.T) {
	repo := store.NewMemory()
	device, kit := createTestCardFromSpec(t, repo, "neo-prior-touch", sim.Spec{
		Model: neoModel, Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
	})
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	lease, err := repo.Open(t.Context(), "neo-prior-touch")
	if err != nil {
		t.Fatal(err)
	}
	revision, raw, err := lease.Load()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _, _, err := state.Decode(raw, vendors.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	slot := snapshot.Current.Slots[byte(piv.SlotAuthentication)]
	slot.TouchPolicy = piv.TouchPolicyAlways
	snapshot.Current.Slots[byte(piv.SlotAuthentication)] = slot
	raw, err = snapshot.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := lease.Commit(revision, raw); err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, "neo-prior-touch")
	_, client := selectedCard(t, device)
	public := credentialAuthorizationPublicKey(t, client, piv.SlotAuthentication)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	touchSign(t, client, public, iso7816.SwSuccess)
}

func TestYubiKeyPIVResetClearsVolatileTouch(t *testing.T) {
	now := time.Unix(1700000000, 0)
	for _, presence := range []string{"cached", "queued"} {
		t.Run(presence, func(t *testing.T) {
			device, client, public, _ := touchSigningCard(t, yubiKey543Model, piv.PinPolicyNever, piv.TouchPolicyCached, sim.WithClock(func() time.Time { return now }))
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			if presence == "cached" {
				touchSign(t, client, public, iso7816.SwSuccess)
			}
			if err := yubikey.NewAdapter().ResetToken(adapters.NewSession(client), adapters.ResetTokenParams{}); err != nil {
				t.Fatal(err)
			}
			kit, err := sim.FactoryCredentials(yubiKey543Model)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			key, err := client.GenerateKeyPairWithPolicies(piv.SlotAuthentication, piv.AlgECCP256, piv.PinPolicyNever, piv.TouchPolicyCached)
			if err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, key.(*ecdsa.PublicKey), iso7816.SwSecurityNotSatisfied)
			if err := device.Touch(); err != nil {
				t.Fatal(err)
			}
			touchSign(t, client, key.(*ecdsa.PublicKey), iso7816.SwSuccess)
		})
	}
}
