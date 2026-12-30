package sim_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"reflect"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyCredentialLengthRefusals(t *testing.T) {
	operations := []struct {
		name                   string
		instruction, reference byte
		lengths                []int
	}{
		{"verify", 0x20, 0x80, []int{1, 2, 3, 7, 9, 16, 255}},
		{"change PIN", 0x24, 0x80, []int{0, 1, 3, 8, 15, 17, 255}},
		{"change PUK", 0x24, 0x81, []int{0, 1, 3, 8, 15, 17, 255}},
		{"unblock", 0x2c, 0x80, []int{0, 1, 3, 8, 15, 17, 255}},
	}
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		for _, operation := range operations {
			for _, verified := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/verified_%t", model, operation.name, verified), func(t *testing.T) {
					device, kit := createTestCardFromSpec(t, store.NewMemory(), "credential-length", sim.Spec{
						Model: model, Slots: map[piv.Slot]sim.Slot{
							piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true},
						},
					})
					_, client := selectedCard(t, device)
					public := credentialAuthorizationPublicKey(t, client, piv.SlotAuthentication)
					digest := sha256.Sum256([]byte("PIN Once after credential length refusal"))
					for _, length := range operation.lengths {
						if verified {
							if err := client.VerifyPIN(kit.PIN()); err != nil {
								t.Fatal(err)
							}
						}
						before := device.Info()
						assertLifecycleStatus(t, client, &iso7816.Command{
							Ins: operation.instruction, P2: operation.reference, Data: bytes.Repeat([]byte{'1'}, length), Le: -1,
						}, iso7816.SwWrongData)
						wantAuthorized := verified && (operation.instruction != 0x20 || model != yubiKey543Model || length == 1)
						if wantAuthorized {
							assertP256Signature(t, client, piv.SlotAuthentication, public, digest)
						} else if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, public, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
							t.Fatalf("signature after refusing %d bytes: %v", length, err)
						}
						if after := device.Info(); after.Revision != before.Revision || !reflect.DeepEqual(after.Counters, before.Counters) {
							t.Fatalf("refusing %d bytes changed persisted state", length)
						}
					}
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatalf("stored PIN: %v", err)
					}
					if err := client.ChangePUK(kit.PUK(), kit.PUK()); err != nil {
						t.Fatalf("stored PUK: %v", err)
					}
				})
			}
		}
	}
}

func TestYubiKeyBlockedPINVerifyWithWrongLength(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		t.Run(model, func(t *testing.T) {
			device, _ := createTestCard(t, store.NewMemory(), model, "blocked-pin-length")
			_, client := selectedCard(t, device)
			exhaustYubiKeyResetCredential(t, client, "PIN")
			before := device.Info()
			want := uint16(iso7816.SwAuthBlocked)
			if model == yubiKey543Model {
				want = iso7816.SwWrongData
			}
			for _, length := range []int{1, 3, 7, 9} {
				assertLifecycleStatus(t, client, &iso7816.Command{
					Ins: 0x20, P2: 0x80, Le: -1, Data: bytes.Repeat([]byte{'1'}, length),
				}, want)
			}
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
			if after := device.Info(); after.Revision != before.Revision || !reflect.DeepEqual(after.Counters, before.Counters) {
				t.Fatal("wrong-length VERIFY with blocked PIN changed persisted state")
			}
		})
	}
}

func TestYubiKeyAllPaddingCurrentReference(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		for _, reference := range []byte{0x80, 0x81} {
			for _, replacement := range []string{"", "987654"} {
				t.Run(fmt.Sprintf("%s/%02X/replacement_length_%d", model, reference, len(replacement)), func(t *testing.T) {
					device, kit := createTestCardFromSpec(t, store.NewMemory(), "padding-current", sim.Spec{
						Model: model, Slots: map[piv.Slot]sim.Slot{
							piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true},
						},
					})
					_, client := selectedCard(t, device)
					public := credentialAuthorizationPublicKey(t, client, piv.SlotAuthentication)
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatal(err)
					}
					assertLifecycleStatus(t, client, &iso7816.Command{
						Ins: 0x24, P2: reference, Data: yubiKeyCredentialPair("", replacement), Le: -1,
					}, 0x63c2)
					digest := sha256.Sum256([]byte("PIN Once after all-padding current credential"))
					if reference == 0x81 || model != neoModel {
						assertP256Signature(t, client, piv.SlotAuthentication, public, digest)
					} else if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, public, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
						t.Fatalf("signature after all-padding current PIN: %v", err)
					}
					pin, puk := 2, 3
					if reference == 0x81 {
						pin, puk = 3, 2
					}
					assertCredentialCounts(t, device, pin, puk)
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatalf("stored PIN: %v", err)
					}
					if err := client.ChangePUK(kit.PUK(), kit.PUK()); err != nil {
						t.Fatalf("stored PUK: %v", err)
					}
				})
			}
		}
	}
}

func TestYubiKey543ChecksCurrentCredentialBeforeShortReplacement(t *testing.T) {
	for _, operation := range []struct {
		name                   string
		instruction, reference byte
	}{
		{"change PIN", 0x24, 0x80}, {"change PUK", 0x24, 0x81}, {"unblock", 0x2c, 0x80},
	} {
		for _, replacement := range []string{"", "123", "12345"} {
			t.Run(fmt.Sprintf("%s/replacement_length_%d", operation.name, len(replacement)), func(t *testing.T) {
				device, kit := createTestCardFromSpec(t, store.NewMemory(), "short-replacement", sim.Spec{
					Model: yubiKey543Model, Slots: map[piv.Slot]sim.Slot{
						piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true},
					},
				})
				_, client := selectedCard(t, device)
				public := credentialAuthorizationPublicKey(t, client, piv.SlotAuthentication)
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
				current := kit.PIN()
				pin, puk := 2, 3
				if operation.reference == 0x81 || operation.instruction == 0x2c {
					current, pin, puk = kit.PUK(), 3, 2
				}
				cmd := &iso7816.Command{
					Ins: operation.instruction, P2: operation.reference,
					Data: yubiKeyCredentialPair("876543", replacement), Le: -1,
				}
				assertLifecycleStatus(t, client, cmd, 0x63c2)
				assertCredentialCounts(t, device, pin, puk)
				cmd.Data = yubiKeyCredentialPair(current, replacement)
				assertLifecycleStatus(t, client, cmd, iso7816.SwWrongData)
				assertCredentialCounts(t, device, 3, 3)
				digest := sha256.Sum256([]byte("PIN Once after short replacement refusal"))
				assertP256Signature(t, client, piv.SlotAuthentication, public, digest)
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatalf("stored PIN: %v", err)
				}
				if err := client.ChangePUK(kit.PUK(), kit.PUK()); err != nil {
					t.Fatalf("stored PUK: %v", err)
				}
			})
		}
	}
}

func TestYubiKey543ShortReplacementCanExhaustRetries(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), yubiKey543Model, "short-replacement-exhaustion")
	_, client := selectedCard(t, device)
	cmd := &iso7816.Command{Ins: 0x24, P2: 0x80, Data: yubiKeyCredentialPair("876543", "123"), Le: -1}
	for i, status := range []uint16{0x63c2, 0x63c1, iso7816.SwAuthBlocked} {
		assertLifecycleStatus(t, client, cmd, status)
		assertCredentialCounts(t, device, 2-i, 3)
	}
	cmd.Data = yubiKeyCredentialPair(kit.PIN(), "123")
	assertLifecycleStatus(t, client, cmd, iso7816.SwAuthBlocked)
	assertCredentialCounts(t, device, 0, 3)
	assertLifecycleStatus(t, client, &iso7816.Command{
		Ins: 0x2c, P2: 0x80, Data: yubiKeyCredentialPair(kit.PUK(), "123"), Le: -1,
	}, iso7816.SwWrongData)
	assertCredentialCounts(t, device, 0, 3)
	if err := client.UnblockPIN(kit.PUK(), kit.PIN()); err != nil {
		t.Fatal(err)
	}
	assertCredentialCounts(t, device, 3, 3)
}

func assertCredentialCounts(t *testing.T, device *sim.Device, pin, puk int) {
	t.Helper()
	counters := device.Info().Counters
	for name, left := range map[string]int{"pin": pin, "puk": puk} {
		if got := counters[name]; got.Left != left || got.Limit != 3 || got.Blocked != (left == 0) {
			t.Fatalf("%s counter = %+v, want %d of 3", name, got, left)
		}
	}
}

func yubiKeyCredentialPair(current, replacement string) []byte {
	data := bytes.Repeat([]byte{0xff}, 16)
	copy(data[:8], current)
	copy(data[8:], replacement)
	return data
}

func TestYubiKey543MetadataWithShortLe(t *testing.T) {
	device, _ := createTestCardFromSpec(t, store.NewMemory(), "metadata-short-le", sim.Spec{
		Model: yubiKey543Model, Slots: map[piv.Slot]sim.Slot{
			piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true},
			piv.SlotSignature:      {Key: piv.AlgECCP256, SyntheticCertificate: true},
		},
	})
	_, client := selectedCard(t, device)
	for _, reference := range []byte{0x80, 0x81, 0x9a, 0x9c, 0xf9} {
		withoutLe := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: reference, Le: -1}, iso7816.SwSuccess)
		withLe := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: reference, Le: 256}, iso7816.SwSuccess)
		if !bytes.Equal(withoutLe, withLe) {
			t.Fatalf("metadata %02X changed with Le=00", reference)
		}
	}
}

func TestYubiKey543EmptyPUKVerify(t *testing.T) {
	device, _ := createTestCard(t, store.NewMemory(), yubiKey543Model, "empty-puk-verify")
	_, client := selectedCard(t, device)
	before := device.Info()
	for range 2 {
		assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0x20, P2: 0x81, Le: -1}, iso7816.SwReferencedDataNotFound)
	}
	assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
	if after := device.Info(); after.Revision != before.Revision || !reflect.DeepEqual(after.Counters, before.Counters) {
		t.Fatal("empty PUK VERIFY changed stored credentials or counters")
	}
}

func TestYubiKeyVerifyUnknownReference(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		for _, withData := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/with_data_%t", model, withData), func(t *testing.T) {
				device, kit := createTestCardFromSpec(t, store.NewMemory(), "verify-unknown-reference", sim.Spec{
					Model: model, Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
				})
				_, client := selectedCard(t, device)
				public := credentialAuthorizationPublicKey(t, client, piv.SlotAuthentication)
				command := &iso7816.Command{Ins: 0x20, Le: -1}
				if withData {
					command.Data = bytes.Repeat([]byte{0xff}, 8)
					copy(command.Data, kit.PIN())
				}
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
				before := device.Info()
				want := uint16(iso7816.SwReferencedDataNotFound)
				if model == yubiKey4Model {
					want = iso7816.SwWrongData
				}
				assertLifecycleStatus(t, client, command, want)
				digest := sha256.Sum256([]byte("PIN Once after VERIFY unknown reference"))
				assertP256Signature(t, client, piv.SlotAuthentication, public, digest)
				if after := device.Info(); after.Revision != before.Revision || !reflect.DeepEqual(after.Counters, before.Counters) {
					t.Fatal("unsupported VERIFY reference changed saved state")
				}
			})
		}
	}
}

func TestNEOPINAlwaysAfterAnotherSignature(t *testing.T) {
	for _, operation := range []string{"PIN Once", "PIN Never", "GET VERSION", "RSA continuation"} {
		t.Run(operation, func(t *testing.T) {
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "neo-signing-freshness", sim.Spec{
				Model: neoModel, Slots: map[piv.Slot]sim.Slot{
					piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true},
					piv.SlotSignature:      {Key: piv.AlgECCP256, SyntheticCertificate: true},
					piv.SlotCardAuth:       {Key: piv.AlgECCP256, SyntheticCertificate: true},
					piv.SlotKeyManagement:  {Key: piv.AlgRSA2048, SyntheticCertificate: true},
				},
			})
			_, client := selectedCard(t, device)
			always := credentialAuthorizationPublicKey(t, client, piv.SlotSignature)
			once := credentialAuthorizationPublicKey(t, client, piv.SlotAuthentication)
			never := credentialAuthorizationPublicKey(t, client, piv.SlotCardAuth)
			digest := sha256.Sum256([]byte("NEO signature before PIN Always"))
			assertP256Signature(t, client, piv.SlotCardAuth, never, digest)
			if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotSignature, always, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("PIN Never signature authorized PIN Always: %v", err)
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			switch operation {
			case "PIN Once":
				assertP256Signature(t, client, piv.SlotAuthentication, once, digest)
			case "PIN Never":
				assertP256Signature(t, client, piv.SlotCardAuth, never, digest)
			case "GET VERSION":
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
			case "RSA continuation":
				representative := make([]byte, 256)
				representative[255] = 1
				response, err := client.Authenticate(piv.AlgRSA2048, piv.SlotKeyManagement, representative)
				if err != nil || !bytes.Equal(response, representative) {
					t.Fatalf("RSA signature response continuation: %v", err)
				}
			}
			if operation == "PIN Once" || operation == "PIN Never" {
				assertP256Signature(t, client, piv.SlotSignature, always, digest)
			}
			if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotSignature, always, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("PIN Always signature without remaining verification: %v", err)
			}
		})
	}
}

func TestYubiKeyQualifiedRefusalsConsumePINAlways(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		for _, instruction := range []byte{0x20, 0x24, 0x2c} {
			t.Run(fmt.Sprintf("%s/%02X", model, instruction), func(t *testing.T) {
				device, kit := createTestCardFromSpec(t, store.NewMemory(), "refusal-pin-always", sim.Spec{
					Model: model, Slots: map[piv.Slot]sim.Slot{piv.SlotSignature: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
				})
				_, client := selectedCard(t, device)
				public := credentialAuthorizationPublicKey(t, client, piv.SlotSignature)
				commands := []struct {
					command *iso7816.Command
					status  uint16
				}{
					{&iso7816.Command{Ins: instruction, P2: 0x80, Data: []byte{'1', '2', '3'}, Le: -1}, iso7816.SwWrongData},
					{&iso7816.Command{Ins: 0x24, P2: 0x80, Data: bytes.Repeat([]byte{0xff}, 16), Le: -1}, 0x63c2},
					{&iso7816.Command{Ins: 0x20, Le: -1}, iso7816.SwReferencedDataNotFound},
				}
				if model == yubiKey4Model {
					commands[2].status = iso7816.SwWrongData
				}
				digest := sha256.Sum256([]byte("PIN Always after qualified credential refusal"))
				for _, step := range commands {
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatal(err)
					}
					assertLifecycleStatus(t, client, step.command, step.status)
					if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotSignature, public, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
						t.Fatalf("credential refusal retained PIN Always verification: %v", err)
					}
				}
			})
		}
	}
}

func TestYubiKey57RetainsUnqualifiedCredentialResponses(t *testing.T) {
	for _, model := range []string{yubiKey573Model, yubiKey574Model} {
		t.Run(model, func(t *testing.T) {
			device, _ := createTestCard(t, store.NewMemory(), model, "credential-scope")
			_, client := selectedCard(t, device)
			before := device.Info()
			for _, instruction := range []byte{0x20, 0x24, 0x2c} {
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: instruction, P2: 0x80, Data: []byte{'1', '2', '3'}, Le: -1}, iso7816.SwWrongLength)
			}
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0x24, P2: 0x80, Data: bytes.Repeat([]byte{0xff}, 16), Le: -1}, iso7816.SwWrongData)
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0x20, P2: 0x81, Le: -1}, iso7816.SwWrongData)
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: 0x80, Le: 256}, iso7816.SwWrongLength)
			if after := device.Info(); after.Revision != before.Revision || !reflect.DeepEqual(after.Counters, before.Counters) {
				t.Fatal("unqualified credential requests changed saved state")
			}
		})
	}
}
