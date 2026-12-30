package sim_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var yubiKeyResetModels = []struct {
	model     string
	algorithm byte
}{
	{neoModel, piv.Alg3DES}, {yubiKey4Model, piv.Alg3DES}, {yubiKey543Model, piv.Alg3DES},
	{yubiKey573Model, piv.AlgAES192}, {yubiKey574Model, piv.AlgAES192},
}

func TestYubiKeyResetPreconditionsAndPadding(t *testing.T) {
	for _, tc := range yubiKeyResetModels {
		for _, first := range []string{"PIN", "PUK"} {
			t.Run(tc.model+"/"+first, func(t *testing.T) {
				device, kit := createTestCardFromSpec(t, store.NewMemory(), "reset-preconditions", sim.Spec{
					Model: tc.model,
					Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
				})
				client, _, _ := selectTestCard(t, device)
				original, err := client.ReadCertificate(piv.SlotAuthentication)
				if err != nil {
					t.Fatal(err)
				}
				if err := client.AuthenticateManagementKeyWithAlgorithm(tc.algorithm, kit.MGM()); err != nil {
					t.Fatal(err)
				}
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
				before := device.Info().Revision
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfb, Le: -1}, 0x6985)
				resetWithData := &iso7816.Command{Ins: 0xfb, Data: []byte{0}, Le: -1}
				legacy := tc.model == neoModel || tc.model == yubiKey4Model
				if legacy {
					assertLifecycleStatus(t, client, resetWithData, 0x6985)
				} else {
					assertLifecycleStatus(t, client, resetWithData, 0x6a80)
				}
				if device.Info().Revision != before {
					t.Fatal("refused reset changed persisted state")
				}
				qualifiedCredentialResponses := legacy || tc.model == yubiKey543Model
				for _, reference := range []byte{0x80, 0x81} {
					want := uint16(iso7816.SwWrongData)
					if qualifiedCredentialResponses {
						want = 0x63c2
					}
					assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0x24, P2: reference, Data: bytes.Repeat([]byte{0xff}, 16), Le: -1}, want)
					if !qualifiedCredentialResponses {
						continue
					}
					if reference == 0x80 {
						if err := client.VerifyPIN(kit.PIN()); err != nil {
							t.Fatal(err)
						}
					} else if err := client.ChangePUK(kit.PUK(), kit.PUK()); err != nil {
						t.Fatal(err)
					}
				}
				before = device.Info().Revision
				wantWrongLength := uint16(iso7816.SwWrongLength)
				if qualifiedCredentialResponses {
					wantWrongLength = iso7816.SwWrongData
				}
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0x20, P2: 0x80, Data: bytes.Repeat([]byte{0xff}, 7), Le: -1}, wantWrongLength)
				if device.Info().Revision != before {
					t.Fatal("refused reset or malformed credential changed persisted state")
				}
				second := "PUK"
				if first == "PUK" {
					second = "PIN"
				}
				exhaustYubiKeyResetCredential(t, client, first)
				before = device.Info().Revision
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfb, Le: -1}, 0x6985)
				if got, err := client.ReadCertificate(piv.SlotAuthentication); err != nil || !bytes.Equal(got, original) || device.Info().Revision != before {
					t.Fatalf("reset with only %s blocked changed card data: %v", first, err)
				}
				exhaustYubiKeyResetCredential(t, client, second)
				reset := &iso7816.Command{Ins: 0xfb, P1: 1, Le: 1}
				if first == "PUK" {
					reset.P1, reset.P2, reset.Le = 0, 1, 256
					if legacy {
						reset = resetWithData
					}
				}
				if !legacy {
					assertLifecycleStatus(t, client, resetWithData, 0x6a80)
				}
				assertLifecycleStatus(t, client, reset, 0x9000)
				status, err := client.PINStatus(piv.PINTypeCard)
				if err != nil || status.Verified || status.RetriesLeft != 3 {
					t.Fatalf("PIN authorization after raw reset = %+v (%v)", status, err)
				}
				if _, err := client.GenerateKeyPair(piv.SlotAuthentication, piv.AlgECCP256); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("management authorization after raw reset: %v", err)
				}
				if _, err := client.ReadCertificate(piv.SlotAuthentication); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("certificate after raw reset: %v", err)
				}
			})
		}
	}
}

func TestYubiKeyManagedResetFactoryState(t *testing.T) {
	for _, tc := range yubiKeyResetModels {
		for _, backend := range []string{"memory", "filesystem"} {
			t.Run(tc.model+"/"+backend, func(t *testing.T) {
				repo := consumerRepository(t, backend)
				const id = "managed-yubikey-reset"
				spec := sim.Spec{
					Model:   tc.model,
					Slots:   make(map[piv.Slot]sim.Slot),
					Objects: map[uint][]byte{piv.ObjectCHUID: testArtifact(t, "chuid.tlv")},
					Retries: sim.Retries{PIN: &sim.Retry{Max: 5, Left: 4}, PUK: &sim.Retry{Max: 6, Left: 5}},
				}
				slots := legacySlots(tc.model == neoModel)
				for _, slot := range slots {
					spec.Slots[slot] = sim.Slot{Key: piv.AlgECCP256, SyntheticCertificate: true}
				}
				custom := sim.NewCredentials("761092", "72649581", bytes.Repeat([]byte{0xa7}, 24))
				device, err := sim.Create(t.Context(), repo, id, spec, custom)
				if err != nil {
					t.Fatal(err)
				}
				checkDeviceOnCleanup(t, device)
				originalInfo := device.Info()
				client, rt, _ := selectTestCard(t, device)
				adapter := rt.Adapter.(*yubikey.Adapter)
				adapters.WithManagementCredentials(tc.algorithm, custom.MGM())(rt.Session)
				originalCertificate, err := adapter.ReadCertificate(rt.Session, piv.SlotAuthentication)
				if err != nil {
					t.Fatal(err)
				}
				if err := rt.Session.AuthenticateManagementKey(adapter); err != nil {
					t.Fatal(err)
				}
				if tc.model == neoModel || tc.model == yubiKey4Model {
					if err := client.PutData(0x5fff02, []byte{0x53, 3, 1, 2, 3}); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := adapter.ChangeManagementKey(rt.Session, piv.AlgAES128, bytes.Repeat([]byte{0xb7}, 16)); err != nil {
						t.Fatalf("rotate to a nonfactory management algorithm: %v", err)
					}
					status, err := adapter.ManagementKeyStatus(rt.Session)
					if err != nil || status.Algorithm != piv.AlgAES128 {
						t.Fatalf("management algorithm before reset = %+v (%v)", status, err)
					}
				}
				if err := client.VerifyPIN(custom.PIN()); err != nil {
					t.Fatal(err)
				}
				if err := adapter.ResetToken(rt.Session, adapters.ResetTokenParams{}); err != nil {
					t.Fatalf("managed reset of populated card: %v", err)
				}
				factory, err := sim.FactoryCredentials(tc.model)
				if err != nil {
					t.Fatal(err)
				}
				if rt.Session.ManagementAlgorithm != 0 || !bytes.Equal(rt.Session.ManagementKey, factory.MGM()) {
					t.Fatal("managed reset did not replace the session management credentials")
				}
				assertYubiKeyFactoryCounters(t, device)
				if _, err := client.GenerateKeyPair(piv.SlotAuthentication, piv.AlgECCP256); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("management authorization after managed reset: %v", err)
				}
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}
				device = reopenTestCard(t, repo, id)
				client, rt, conn := selectTestCard(t, device)
				if info := device.Info(); info.Serial != originalInfo.Serial || info.ReaderID != originalInfo.ReaderID || info.Model != originalInfo.Model {
					t.Fatal("factory reset changed immutable card identity")
				}
				assertYubiKeyFactoryCounters(t, device)
				if err := client.VerifyPIN(custom.PIN()); !iso7816.IsStatus(err, 0x63c2) {
					t.Fatalf("old PIN after reset: %v", err)
				}
				if err := client.VerifyPIN(factory.PIN()); err != nil {
					t.Fatalf("factory PIN after reset: %v", err)
				}
				if err := client.ChangePUK(custom.PUK(), factory.PUK()); !iso7816.IsStatus(err, 0x63c2) {
					t.Fatalf("old PUK after reset: %v", err)
				}
				if err := client.ChangePUK(factory.PUK(), factory.PUK()); err != nil {
					t.Fatalf("factory PUK after reset: %v", err)
				}
				if err := client.AuthenticateManagementKeyWithAlgorithm(tc.algorithm, custom.MGM()); err == nil {
					t.Fatal("old management key remained valid after reset")
				}
				if err := client.AuthenticateManagementKeyWithAlgorithm(tc.algorithm, factory.MGM()); err != nil {
					t.Fatalf("factory management key with algorithm %02X: %v", tc.algorithm, err)
				}
				if tc.model != neoModel && tc.model != yubiKey4Model {
					status, err := adapter.ManagementKeyStatus(rt.Session)
					if err != nil || status.Algorithm != tc.algorithm || status.DefaultState != piv.DefaultFactory {
						t.Fatalf("management metadata after reset = %+v (%v)", status, err)
					}
				}
				private := lifecycleP256Key(t)
				digest := sha256.Sum256([]byte("key removal after PIV reset"))
				emptySlotStatus := iso7816.SwReferencedDataNotFound
				switch tc.model {
				case neoModel:
					emptySlotStatus = 0x6b00
				case yubiKey4Model, yubiKey543Model:
					emptySlotStatus = iso7816.SwWrongData
				}
				for _, slot := range slots {
					if _, err := adapter.ReadCertificate(rt.Session, slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
						t.Fatalf("certificate in %s after reset: %v", slot, err)
					}
					if _, err := adapter.ReadPublicKey(rt.Session, slot); !errors.Is(err, piv.ErrPublicKeyNotFound) {
						t.Fatalf("public key in %s after reset: %v", slot, err)
					}
					// Private operations detect a key left behind after clearing its public objects.
					if _, err := client.SignECDSA(piv.AlgECCP256, slot, &private.PublicKey, digest[:]); !iso7816.IsStatus(err, emptySlotStatus) {
						t.Fatalf("private key in %s after reset: %v", slot, err)
					}
				}
				if _, err := client.GetData(piv.ObjectCHUID); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("seeded CHUID after reset: %v", err)
				}
				if tc.model == neoModel || tc.model == yubiKey4Model {
					if _, err := client.GetData(0x5fff02); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
						t.Fatalf("additional public object after reset: %v", err)
					}
				}
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				if err := device.RestoreInitial(); err != nil {
					t.Fatal(err)
				}
				client, rt, _ = selectTestCard(t, device)
				if got, err := adapter.ReadCertificate(rt.Session, piv.SlotAuthentication); err != nil || !bytes.Equal(got, originalCertificate) {
					t.Fatalf("restore initial certificate after factory reset: %v", err)
				}
				if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, spec.Objects[piv.ObjectCHUID]) {
					t.Fatal("restore initial did not recover seeded CHUID")
				}
				for reference, want := range map[string]sim.Counter{"pin": originalInfo.Counters["pin"], "puk": originalInfo.Counters["puk"]} {
					if got := device.Info().Counters[reference]; got != want {
						t.Fatalf("restored %s counter = %+v, want %+v", reference, got, want)
					}
				}
				if err := client.VerifyPIN(custom.PIN()); err != nil {
					t.Fatalf("restored initial PIN: %v", err)
				}
				if err := client.AuthenticateManagementKeyWithAlgorithm(tc.algorithm, custom.MGM()); err != nil {
					t.Fatalf("restored initial management key: %v", err)
				}
			})
		}
	}
}

func TestYubiKeyResetPreservesAttestationCA(t *testing.T) {
	for _, model := range []string{yubiKey543Model, yubiKey573Model, yubiKey574Model} {
		for _, algorithm := range []byte{0, piv.AlgECCP256, piv.AlgECCP384, piv.AlgMLDSA87} {
			t.Run(fmt.Sprintf("%s/%02X", model, algorithm), func(t *testing.T) {
				repo := store.NewMemory()
				const id = "reset-attestation"
				device, kit := createTestCardFromSpec(t, repo, id, sim.Spec{Model: model, AttestationAlgorithm: algorithm})
				client, rt, _ := selectTestCard(t, device)
				adapter := rt.Adapter.(*yubikey.Adapter)
				adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
				issuer := readAttestationIssuer(t, rt)
				metadata := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: 0xf9, Le: -1}, 0x9000)
				original, err := adapter.GenerateKey(rt.Session, piv.SlotAuthentication, piv.AlgECCP256, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				attested, err := adapter.AttestKey(rt.Session, piv.SlotAuthentication)
				if err != nil {
					t.Fatal(err)
				}
				assertAttestedKey(t, attested, issuer, original)
				if err := adapter.ResetToken(rt.Session, adapters.ResetTokenParams{}); err != nil {
					t.Fatalf("managed reset before attestation: %v", err)
				}
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}
				device = reopenTestCard(t, repo, id)
				client, rt, _ = selectTestCard(t, device)
				adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
				if got := readAttestationIssuer(t, rt); !bytes.Equal(got.Raw, issuer.Raw) {
					t.Fatal("PIV reset changed attestation certificate 5FFF01")
				}
				if got := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: 0xf9, Le: -1}, 0x9000); !bytes.Equal(got, metadata) {
					t.Fatal("PIV reset changed F9 metadata or attestation public key")
				}
				if _, err := adapter.AttestKey(rt.Session, piv.SlotAuthentication); !iso7816.IsStatus(err, iso7816.SwWrongData) {
					t.Fatalf("attestation of removed user key: %v", err)
				}
				fresh, err := adapter.GenerateKey(rt.Session, piv.SlotAuthentication, piv.AlgECCP256, 0, 0)
				if err != nil || piv.PublicKeysEqual(original, fresh) {
					t.Fatalf("generate fresh key after reset: %v", err)
				}
				attested, err = adapter.AttestKey(rt.Session, piv.SlotAuthentication)
				if err != nil {
					t.Fatalf("attest fresh key after reset: %v", err)
				}
				assertAttestedKey(t, attested, issuer, fresh)
			})
		}
	}
}

func exhaustYubiKeyResetCredential(t *testing.T, client *piv.Client, credential string) {
	t.Helper()
	command := &iso7816.Command{Ins: 0x20, P2: 0x80, Data: bytes.Repeat([]byte{0xff}, 8), Le: -1}
	if credential == "PUK" {
		command.Ins = 0x2c
		command.Data = bytes.Repeat([]byte{0xff}, 16)
	}
	for _, status := range []uint16{0x63c2, 0x63c1, 0x6983, 0x6983} {
		assertLifecycleStatus(t, client, command, status)
	}
}

func assertYubiKeyFactoryCounters(t *testing.T, device *sim.Device) {
	t.Helper()
	for _, reference := range []string{"pin", "puk"} {
		if got := device.Info().Counters[reference]; got.Kind != sim.CounterKnown || got.Limit != 3 || got.Left != 3 || got.Blocked {
			t.Fatalf("factory %s retries = %+v, want three unblocked attempts", reference, got)
		}
	}
}

func TestYubiKeyResetCommitFailures(t *testing.T) {
	for _, tc := range []struct {
		name  string
		point sim.FaultPoint
		reset bool
	}{
		{"aborted", sim.FaultAbortBeforeCommit, false},
		{"response lost", sim.FaultDropAfterCommit, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := store.NewMemory()
			const id = "reset-commit-failure"
			device, _ := createTestCardFromSpec(t, repo, id, sim.Spec{
				Model: yubiKey543Model,
				Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
			})
			client, rt, _ := selectTestCard(t, device)
			issuer := readAttestationIssuer(t, rt)
			original, err := client.ReadCertificate(piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			exhaustYubiKeyResetCredential(t, client, "PIN")
			exhaustYubiKeyResetCredential(t, client, "PUK")
			before := device.Info().Revision
			if err := device.InjectFault(sim.Fault{Class: sim.CommandVendor, Point: tc.point, Occurrence: 1}); err != nil {
				t.Fatal(err)
			}
			if err := client.Reset(); !errors.Is(err, sim.ErrTransport) {
				t.Fatalf("reset fault: %v", err)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			client, rt, _ = selectTestCard(t, device)
			wantRevision := before
			if tc.reset {
				wantRevision++
			}
			if got := device.Info().Revision; got != wantRevision {
				t.Fatalf("revision after fault = %d, want %d", got, wantRevision)
			}
			for _, reference := range []string{"pin", "puk"} {
				counter := device.Info().Counters[reference]
				wantLeft := 0
				if tc.reset {
					wantLeft = 3
				}
				if counter.Left != wantLeft || counter.Blocked == tc.reset {
					t.Fatalf("%s counter after fault = %+v", reference, counter)
				}
			}
			got, err := client.ReadCertificate(piv.SlotAuthentication)
			if tc.reset {
				if !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("certificate after committed reset: %v", err)
				}
			} else if err != nil || !bytes.Equal(got, original) {
				t.Fatalf("certificate after aborted reset: %v", err)
			}
			if got := readAttestationIssuer(t, rt); !bytes.Equal(got.Raw, issuer.Raw) {
				t.Fatal("reset fault changed attestation CA")
			}
		})
	}
}
