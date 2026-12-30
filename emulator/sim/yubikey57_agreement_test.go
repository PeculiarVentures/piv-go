package sim_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKey57ManagedImportMatrix(t *testing.T) {
	for _, algorithm := range []byte{
		piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072, piv.AlgRSA4096,
		piv.AlgECCP256, piv.AlgECCP384, piv.AlgEd25519, piv.AlgX25519,
	} {
		private, public := yubiKey57ImportKey(t, algorithm)
		for _, model := range []string{yubiKey573Model, yubiKey574Model} {
			t.Run(fmt.Sprintf("%s/%02X", model, algorithm), func(t *testing.T) {
				repo := store.NewMemory()
				const id = "yk57-import"
				device, kit := createTestCard(t, repo, model, id)
				_, runtime, _ := selectTestCard(t, device)
				adapter := runtime.Adapter.(*yubikey.Adapter)
				adapters.WithManagementCredentials(0, kit.MGM())(runtime.Session)
				revision := device.Info().Revision
				if err := runtime.Session.Client.ImportKey(piv.SlotKeyManagement, algorithm, private, piv.PinPolicyAlways, piv.TouchPolicyNever); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("unauthenticated import: %v", err)
				}
				if device.Info().Revision != revision {
					t.Fatal("unauthenticated import changed persisted state")
				}
				for _, slot := range []piv.Slot{piv.SlotKeyManagement, 0x95} {
					if err := adapter.ImportKey(runtime.Session, slot, algorithm, private, piv.PinPolicyAlways, piv.TouchPolicyNever); err != nil {
						t.Fatalf("managed import in %s: %v", slot, err)
					}
					got, err := adapter.ReadPublicKey(runtime.Session, slot)
					if err != nil || !piv.PublicKeysEqual(got, public) {
						t.Fatalf("public key after import in %s: %v", slot, err)
					}
					assertLifecycleOrigin(t, runtime.Session.Client, slot, false, 2)
				}
				if _, rsaKey := public.(*rsa.PublicKey); rsaKey {
					chained := false
					for _, event := range device.Events() {
						if event.Class == sim.CommandImportKey && event.Header != nil && event.Header.CLA == 0x10 {
							chained = true
							if event.SW != iso7816.SwSuccess || event.RevisionBefore != event.RevisionAfter {
								t.Fatal("intermediate RSA import changed state or failed")
							}
						}
					}
					if !chained {
						t.Fatal("SDK RSA import did not use APDU chaining")
					}
				}
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}
				device = reopenTestCard(t, repo, id)
				client, runtime, _ := selectTestCard(t, device)
				for _, slot := range []piv.Slot{piv.SlotKeyManagement, 0x95} {
					got, err := adapter.ReadPublicKey(runtime.Session, slot)
					if err != nil || !piv.PublicKeysEqual(got, public) {
						t.Fatalf("public key after reopening in %s: %v", slot, err)
					}
					if algorithm == piv.AlgX25519 {
						peer, want := yubiKey57AgreementPeer(t, algorithm, public)
						if err := client.VerifyPIN(kit.PIN()); err != nil {
							t.Fatal(err)
						}
						got, err := client.CalculateSecret(slot, peer)
						if err != nil || !bytes.Equal(got, want) {
							t.Fatalf("imported X25519 agreement in %s: %v", slot, err)
						}
					} else {
						checkYubiKey5Signature(t, client, kit.PIN(), slot, algorithm, public)
					}
				}
			})
		}
	}
}

func yubiKey57ImportKey(t *testing.T, algorithm byte) (crypto.PrivateKey, crypto.PublicKey) {
	t.Helper()
	if algorithm == piv.AlgRSA1024 || algorithm == piv.AlgRSA2048 || algorithm == piv.AlgECCP384 {
		private := qualifiedImportKey(t, algorithm)
		return private, private.Public()
	}
	return yubiKey574ImportKey(t, algorithm)
}

func yubiKey57AgreementPeer(t *testing.T, algorithm byte, public crypto.PublicKey) ([]byte, []byte) {
	t.Helper()
	curve := ecdh.X25519()
	if algorithm == piv.AlgECCP256 {
		curve = ecdh.P256()
	} else if algorithm == piv.AlgECCP384 {
		curve = ecdh.P384()
	}
	var cardPublic *ecdh.PublicKey
	var err error
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		cardPublic, err = key.ECDH()
	case *ecdh.PublicKey:
		cardPublic = key
	case *piv.OpaquePublicKey:
		cardPublic, err = curve.NewPublicKey(key.Raw)
	default:
		t.Fatalf("unexpected agreement public key %T", public)
	}
	if err != nil {
		t.Fatal(err)
	}
	peer, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(cardPublic)
	if err != nil {
		t.Fatal(err)
	}
	return peer.PublicKey().Bytes(), want
}

func TestYubiKey57AgreementSnapshotAndPolicies(t *testing.T) {
	for _, model := range []string{yubiKey573Model, yubiKey574Model} {
		for _, algorithm := range []byte{piv.AlgECCP256, piv.AlgECCP384, piv.AlgX25519} {
			for _, imported := range []bool{false, true} {
				for _, tc := range []struct {
					name   string
					slot   piv.Slot
					policy byte
				}{
					{"primary-once", piv.SlotKeyManagement, piv.PinPolicyOnce},
					{"retired-always", 0x95, piv.PinPolicyAlways},
					{"primary-never", piv.SlotKeyManagement, piv.PinPolicyNever},
				} {
					t.Run(fmt.Sprintf("%s/%02X/imported=%t/%s", model, algorithm, imported, tc.name), func(t *testing.T) {
						repo := consumerRepository(t, "filesystem")
						const id = "yk57-agreement"
						device, kit := createTestCard(t, repo, model, id)
						_, runtime, _ := selectTestCard(t, device)
						adapter := runtime.Adapter.(*yubikey.Adapter)
						adapters.WithManagementCredentials(0, kit.MGM())(runtime.Session)
						var public crypto.PublicKey
						origin := byte(1)
						if imported {
							private, expected := yubiKey57ImportKey(t, algorithm)
							public, origin = expected, 2
							if err := adapter.ImportKey(runtime.Session, tc.slot, algorithm, private, tc.policy, piv.TouchPolicyNever); err != nil {
								t.Fatalf("import agreement key: %v", err)
							}
						} else {
							var err error
							public, err = adapter.GenerateKey(runtime.Session, tc.slot, algorithm, tc.policy, piv.TouchPolicyNever)
							if err != nil {
								t.Fatalf("generate agreement key: %v", err)
							}
						}
						if err := device.Close(); err != nil {
							t.Fatal(err)
						}
						device = reopenTestCard(t, repo, id)
						client, runtime, conn := selectTestCard(t, device)
						readback, err := adapter.ReadPublicKey(runtime.Session, tc.slot)
						if err != nil || !piv.PublicKeysEqual(readback, public) {
							t.Fatalf("reopened agreement public key: %v", err)
						}
						assertLifecycleOrigin(t, client, tc.slot, false, origin)
						peer, want := yubiKey57AgreementPeer(t, algorithm, public)
						command := privateOperationAPDU(algorithm, tc.slot, true, 0x85, peer)
						if tc.policy != piv.PinPolicyNever {
							assertAPDUStatus(t, conn, command, iso7816.SwSecurityNotSatisfied)
							if err := client.VerifyPIN(kit.PIN()); err != nil {
								t.Fatal(err)
							}
						}
						revision := device.Info().Revision
						invalid := make([]byte, len(peer))
						if algorithm != piv.AlgX25519 {
							invalid[0] = 4
						}
						assertAPDUStatus(t, conn, privateOperationAPDU(algorithm, tc.slot, true, 0x85, invalid), iso7816.SwWrongData)
						if tc.policy == piv.PinPolicyAlways {
							assertAPDUStatus(t, conn, command, iso7816.SwSecurityNotSatisfied)
							if err := client.VerifyPIN(kit.PIN()); err != nil {
								t.Fatal(err)
							}
						}
						if got := privateOperationOutput(t, conn, command); !bytes.Equal(got, want) {
							t.Fatal("card agreement output differs from host calculation")
						}
						if tc.policy == piv.PinPolicyAlways {
							assertAPDUStatus(t, conn, command, iso7816.SwSecurityNotSatisfied)
						} else if got := privateOperationOutput(t, conn, command); !bytes.Equal(got, want) {
							t.Fatal("repeated agreement output differs")
						}
						if device.Info().Revision != revision {
							t.Fatal("agreement or failed peer request changed persistent state")
						}
					})
				}
			}
		}
	}
}

func TestYubiKey573MetadataOnlyX25519Snapshot(t *testing.T) {
	repo := store.NewMemory()
	const id = "yk573-metadata-only"
	const slot = piv.Slot(0x95)
	device, kit := createTestCardFromSpec(t, repo, id, sim.Spec{
		Model: yubiKey573Model,
		Slots: map[piv.Slot]sim.Slot{slot: {Key: piv.AlgX25519}},
	})
	client, runtime, _ := selectTestCard(t, device)
	adapter := runtime.Adapter.(*yubikey.Adapter)
	public, err := adapter.ReadPublicKey(runtime.Session, slot)
	if err != nil {
		t.Fatal(err)
	}
	metadata := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: byte(slot), Le: -1}, iso7816.SwSuccess)
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	lease, err := repo.Open(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	revision, data, err := lease.Load()
	if err != nil {
		t.Fatal(err)
	}
	var snapshot state.Snapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		t.Fatal(err)
	}
	// Earlier 5.7.3 snapshots stored the generated public key without PKCS8.
	initial, current := snapshot.Initial.Slots[byte(slot)], snapshot.Current.Slots[byte(slot)]
	initial.PrivateKeyPKCS8, current.PrivateKeyPKCS8 = nil, nil
	snapshot.Initial.Slots[byte(slot)], snapshot.Current.Slots[byte(slot)] = initial, current
	data, err = snapshot.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := lease.Commit(revision, data); err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, id)
	client, runtime, _ = selectTestCard(t, device)
	if got := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: byte(slot), Le: -1}, iso7816.SwSuccess); !bytes.Equal(got, metadata) {
		t.Fatal("opening an old metadata-only key changed its metadata")
	}
	peer, _ := yubiKey57AgreementPeer(t, piv.AlgX25519, public)
	if _, err := client.CalculateSecret(slot, peer); !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
		t.Fatalf("old metadata-only key agreement: %v", err)
	}
	adapters.WithManagementCredentials(0, kit.MGM())(runtime.Session)
	fresh, err := adapter.GenerateKey(runtime.Session, slot, piv.AlgX25519, piv.PinPolicyOnce, piv.TouchPolicyNever)
	if err != nil {
		t.Fatalf("replace old metadata-only key: %v", err)
	}
	peer, want := yubiKey57AgreementPeer(t, piv.AlgX25519, fresh)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	got, err := client.CalculateSecret(slot, peer)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("agreement after replacing old metadata-only key: %v", err)
	}
}
