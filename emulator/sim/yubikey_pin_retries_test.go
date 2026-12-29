package sim_test

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeySetPINRetriesRequiresBothAuthorizations(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		for _, present := range []string{"neither", "PIN", "management"} {
			t.Run(model+"/"+present, func(t *testing.T) {
				device, kit := createRetryConfigurationCard(t, store.NewMemory(), model)
				_, client := selectedCard(t, device)
				if present == "PIN" {
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatal(err)
					}
				}
				if present == "management" {
					if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
						t.Fatal(err)
					}
				}
				before := device.Info()
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfa, P1: 7, P2: 8, Le: -1}, iso7816.SwSecurityNotSatisfied)
				after := device.Info()
				if before.Revision != after.Revision || !reflect.DeepEqual(before.Counters, after.Counters) {
					t.Fatal("unauthorized retry configuration changed counters or persistent state")
				}
				if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, testArtifact(t, "chuid.tlv")) {
					t.Fatal("unauthorized retry configuration changed card objects")
				}
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatalf("PIN after unauthorized request: %v", err)
				}
				if err := client.ChangePUK(kit.PUK(), kit.PUK()); err != nil {
					t.Fatalf("PUK after unauthorized request: %v", err)
				}
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
					t.Fatalf("management key after unauthorized request: %v", err)
				}
			})
		}
	}
}

func TestYubiKeySetPINRetriesFactoryCredentialsRepeatAndReopen(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		t.Run(model, func(t *testing.T) {
			repo := consumerRepository(t, "filesystem")
			device, kit := createRetryConfigurationCard(t, repo, model)
			_, client := selectedCard(t, device)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfa, P1: 4, P2: 5, Le: -1}, iso7816.SwSuccess)
			first := device.Info()
			wantPIN, wantPUK := 7, 8
			repeatStatus := uint16(iso7816.SwSuccess)
			if model == neoModel {
				wantPIN, wantPUK = 4, 5
				repeatStatus = iso7816.SwSecurityNotSatisfied
			}
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfa, P1: 7, P2: 8, Le: -1}, repeatStatus)
			if model == neoModel && device.Info().Revision != first.Revision {
				t.Fatal("refused NEO repeat changed persistent state")
			}
			assertConfiguredRetryCounters(t, device, wantPIN, wantPUK)
			if model == neoModel {
				factory, err := sim.FactoryCredentials(model)
				if err != nil {
					t.Fatal(err)
				}
				if err := client.VerifyPIN(factory.PIN()); err != nil {
					t.Fatal(err)
				}
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfa, P1: byte(wantPIN), P2: byte(wantPUK), Le: -1}, iso7816.SwSuccess)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, "retry-configuration")
			_, client = selectedCard(t, device)
			assertConfiguredRetryCounters(t, device, wantPIN, wantPUK)
			status, err := client.PINStatus(piv.PINTypeCard)
			if err != nil || status.Verified || status.RetriesLeft != wantPIN {
				t.Fatalf("PIN status after reopening = %+v (%v)", status, err)
			}
			if model == yubiKey543Model {
				adapter := yubikey.NewAdapter()
				session := adapters.NewSession(client)
				for _, reference := range []struct {
					typeID piv.PINType
					limit  int
				}{{piv.PINTypeCard, wantPIN}, {piv.PINTypePUK, wantPUK}} {
					status, err := adapter.PINStatus(session, reference.typeID)
					if err != nil || status.MaxRetries != reference.limit || status.RetriesLeft != reference.limit || status.DefaultState != piv.DefaultFactory {
						t.Fatalf("reference %02X metadata after reopening = %+v (%v)", reference.typeID, status, err)
					}
				}
			}
			factory, err := sim.FactoryCredentials(model)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.VerifyPIN(kit.PIN()); !iso7816.IsStatus(err, 0x63c0|uint16(wantPIN-1)) {
				t.Fatalf("old PIN remained valid or counter differs: %v", err)
			}
			if err := client.VerifyPIN(factory.PIN()); err != nil {
				t.Fatalf("factory PIN: %v", err)
			}
			if err := client.ChangePUK(kit.PUK(), factory.PUK()); !iso7816.IsStatus(err, 0x63c0|uint16(wantPUK-1)) {
				t.Fatalf("old PUK remained valid or counter differs: %v", err)
			}
			if err := client.ChangePUK(factory.PUK(), factory.PUK()); err != nil {
				t.Fatalf("factory PUK: %v", err)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatalf("configured management key: %v", err)
			}
			if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, testArtifact(t, "chuid.tlv")) {
				t.Fatal("retry configuration changed CHUID")
			}
			assertConfiguredRetryCounters(t, device, wantPIN, wantPUK)
		})
	}
}

func TestYubiKeySetPINRetriesFramingAndLargeLimits(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		for _, framing := range []string{"short Le", "data byte"} {
			t.Run(model+"/"+framing, func(t *testing.T) {
				repo := consumerRepository(t, "filesystem")
				device, kit := createRetryConfigurationCard(t, repo, model)
				_, client := selectedCard(t, device)
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
					t.Fatal(err)
				}
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
				command := &iso7816.Command{Ins: 0xfa, P1: 17, P2: 19, Le: 256}
				if framing == "data byte" {
					command.Data, command.Le = []byte{0}, -1
				}
				before := device.Info()
				want := uint16(iso7816.SwSuccess)
				if model == yubiKey543Model && framing == "data byte" {
					want = iso7816.SwWrongData
				}
				assertLifecycleStatus(t, client, command, want)
				if want != iso7816.SwSuccess {
					after := device.Info()
					if before.Revision != after.Revision || !reflect.DeepEqual(before.Counters, after.Counters) {
						t.Fatal("rejected request changed counters or persistent state")
					}
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatalf("PIN after rejected request: %v", err)
					}
					if err := client.ChangePUK(kit.PUK(), kit.PUK()); err != nil {
						t.Fatalf("PUK after rejected request: %v", err)
					}
					return
				}
				assertConfiguredRetryCounters(t, device, 17, 19)
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}
				device = reopenTestCard(t, repo, "retry-configuration")
				_, client = selectedCard(t, device)
				assertConfiguredRetryCounters(t, device, 17, 19)
				status, err := client.PINStatus(piv.PINTypeCard)
				if err != nil || status.RetriesLeft != 15 {
					t.Fatalf("saturated PIN status = %+v (%v)", status, err)
				}
				if model == yubiKey543Model {
					adapter := yubikey.NewAdapter()
					session := adapters.NewSession(client)
					for _, reference := range []struct {
						typeID piv.PINType
						limit  int
					}{{piv.PINTypeCard, 17}, {piv.PINTypePUK, 19}} {
						status, err := adapter.PINStatus(session, reference.typeID)
						if err != nil || status.MaxRetries != reference.limit || status.RetriesLeft != reference.limit {
							t.Fatalf("reference %02X large-limit metadata = %+v (%v)", reference.typeID, status, err)
						}
					}
				}
				factory, err := sim.FactoryCredentials(model)
				if err != nil {
					t.Fatal(err)
				}
				if err := client.VerifyPIN(factory.PIN()); err != nil {
					t.Fatalf("factory PIN with large retry limit: %v", err)
				}
				if err := client.ChangePUK(kit.PUK(), factory.PUK()); !iso7816.IsStatus(err, 0x63cf) {
					t.Fatalf("saturated PUK remaining count: %v", err)
				}
				if err := client.ChangePUK(factory.PUK(), factory.PUK()); err != nil {
					t.Fatalf("factory PUK with large retry limit: %v", err)
				}
				assertConfiguredRetryCounters(t, device, 17, 19)
			})
		}
	}
}

func createRetryConfigurationCard(t *testing.T, repo store.Repository, model string) (*sim.Device, *sim.Credentials) {
	t.Helper()
	kit := sim.NewCredentials("761092", "72649581", bytes.Repeat([]byte{0xa7}, 24))
	device, err := sim.Create(t.Context(), repo, "retry-configuration", sim.Spec{
		Model:   model,
		Objects: map[uint][]byte{piv.ObjectCHUID: testArtifact(t, "chuid.tlv")},
		Retries: sim.Retries{PIN: &sim.Retry{Max: 5, Left: 4}, PUK: &sim.Retry{Max: 6, Left: 5}},
	}, kit)
	if err != nil {
		t.Fatal(err)
	}
	checkDeviceOnCleanup(t, device)
	return device, kit
}

func assertConfiguredRetryCounters(t *testing.T, device *sim.Device, pin, puk int) {
	t.Helper()
	for _, reference := range []struct {
		name  string
		limit int
	}{{"pin", pin}, {"puk", puk}} {
		counter := device.Info().Counters[reference.name]
		if counter.Limit != reference.limit || counter.Left != reference.limit || counter.Blocked {
			t.Fatalf("%s configured counter = %+v, want limit and remaining %d", reference.name, counter, reference.limit)
		}
	}
}
