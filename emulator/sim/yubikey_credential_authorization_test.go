package sim_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"reflect"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyPINAuthorizationAfterCredentialOperations(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		for _, verified := range []bool{false, true} {
			for _, operation := range []string{"change PIN", "wrong current PIN", "unblock PIN", "wrong PUK", "wrong PIN"} {
				t.Run(fmt.Sprintf("%s/verified_%t/%s", model, verified, operation), func(t *testing.T) {
					repo := consumerRepository(t, "filesystem")
					device, kit := createTestCardFromSpec(t, repo, "credential-authorization", sim.Spec{
						Model: model,
						Slots: map[piv.Slot]sim.Slot{
							piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true},
						},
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
					key := parsed.PublicKey.(*ecdsa.PublicKey)
					digest := sha256.Sum256([]byte("PIN authorization after credential operation"))
					if verified {
						if err := client.VerifyPIN(kit.PIN()); err != nil {
							t.Fatal(err)
						}
					}
					currentPIN := kit.PIN()
					pinLeft, pukLeft := 3, 3
					var operationErr error
					wantStatus := uint16(iso7816.SwSuccess)
					switch operation {
					case "change PIN":
						operationErr = client.ChangePIN(kit.PIN(), nextTestPIN)
						currentPIN = nextTestPIN
					case "wrong current PIN":
						operationErr = client.ChangePIN(wrongTestPIN, nextTestPIN)
						wantStatus, pinLeft = 0x63c2, 2
					case "unblock PIN":
						operationErr = client.UnblockPIN(kit.PUK(), nextTestPIN)
						currentPIN = nextTestPIN
					case "wrong PUK":
						operationErr = client.UnblockPIN(wrongTestPUK, nextTestPIN)
						wantStatus, pukLeft = 0x63c2, 2
					case "wrong PIN":
						operationErr = client.VerifyPIN(wrongTestPIN)
						wantStatus, pinLeft = 0x63c2, 2
					}
					if wantStatus == iso7816.SwSuccess {
						if operationErr != nil {
							t.Fatalf("credential operation: %v", operationErr)
						}
					} else if !iso7816.IsStatus(operationErr, wantStatus) {
						t.Fatalf("credential operation: %v, want %04X", operationErr, wantStatus)
					}
					wantAuthorized := verified
					switch operation {
					case "change PIN", "wrong current PIN", "unblock PIN":
						wantAuthorized = verified && model != neoModel
					case "wrong PIN":
						wantAuthorized = verified && model == yubiKey4Model
					}
					if wantAuthorized {
						assertP256Signature(t, client, piv.SlotAuthentication, key, digest)
					} else if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, key, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
						t.Fatalf("signature without retained authorization: %v", err)
					}
					wantCounters := map[string]int{"pin": pinLeft, "puk": pukLeft}
					for reference, left := range wantCounters {
						counter := device.Info().Counters[reference]
						if counter.Left != left || counter.Limit != 3 || counter.Blocked {
							t.Fatalf("%s counter = %+v, want %d attempts", reference, counter, left)
						}
					}
					beforeReset := device.Info()
					if err := device.Reinsert(); err != nil {
						t.Fatal(err)
					}
					_, client = selectedCard(t, device)
					if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, key, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
						t.Fatalf("card reset retained PIN authorization: %v", err)
					}
					if err := device.Close(); err != nil {
						t.Fatal(err)
					}
					device = reopenTestCard(t, repo, "credential-authorization")
					if !reflect.DeepEqual(beforeReset.Counters, device.Info().Counters) {
						t.Fatal("reopening changed credential counters")
					}
					_, client = selectedCard(t, device)
					if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, key, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
						t.Fatalf("reopening retained PIN authorization: %v", err)
					}
					if err := client.VerifyPIN(currentPIN); err != nil {
						t.Fatalf("stored PIN after reopening: %v", err)
					}
					if err := client.ChangePUK(kit.PUK(), kit.PUK()); err != nil {
						t.Fatalf("stored PUK after reopening: %v", err)
					}
					assertP256Signature(t, client, piv.SlotAuthentication, key, digest)
				})
			}
		}
	}
}

func TestYubiKeyPINAuthorizationThroughRetryExhaustion(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		for _, verified := range []bool{false, true} {
			for _, operation := range []string{"wrong PIN", "wrong current PIN", "wrong PUK", "PIN padding", "PUK padding"} {
				t.Run(fmt.Sprintf("%s/verified_%t/%s", model, verified, operation), func(t *testing.T) {
					device, kit := createTestCardFromSpec(t, store.NewMemory(), "credential-exhaustion", sim.Spec{
						Model: model, Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
					})
					_, client := selectedCard(t, device)
					key := credentialAuthorizationPublicKey(t, client, piv.SlotAuthentication)
					digest := sha256.Sum256([]byte("PIN authorization during retry exhaustion"))
					if verified {
						if err := client.VerifyPIN(kit.PIN()); err != nil {
							t.Fatal(err)
						}
					}
					for attempt, sw := range []uint16{0x63c2, 0x63c1, iso7816.SwAuthBlocked, iso7816.SwAuthBlocked} {
						var err error
						counterName := "pin"
						switch operation {
						case "PIN padding", "PUK padding":
							command := &iso7816.Command{Ins: 0x20, P2: 0x80, Data: bytes.Repeat([]byte{0xff}, 8), Le: -1}
							if operation == "PUK padding" {
								command.Ins = 0x2c
								command.Data = bytes.Repeat([]byte{0xff}, 16)
								counterName = "puk"
							}
							response, runErr := client.Execute(command)
							if runErr != nil {
								t.Fatal(runErr)
							}
							err = response.Err()
						case "wrong PIN":
							err = client.VerifyPIN(wrongTestPIN)
						case "wrong current PIN":
							err = client.ChangePIN(wrongTestPIN, nextTestPIN)
						case "wrong PUK":
							err = client.UnblockPIN(wrongTestPUK, nextTestPIN)
							counterName = "puk"
						}
						if !iso7816.IsStatus(err, sw) {
							t.Fatalf("attempt %d returned %v, want %04X", attempt+1, err, sw)
						}
						wantAuthorized := verified && (counterName == "puk" || model == yubiKey4Model ||
							(operation == "wrong current PIN" && model == yubiKey543Model))
						if wantAuthorized {
							assertP256Signature(t, client, piv.SlotAuthentication, key, digest)
						} else if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, key, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
							t.Fatalf("signature after attempt %d: %v", attempt+1, err)
						}
						counter := device.Info().Counters[counterName]
						left := max(2-attempt, 0)
						if counter.Left != left || counter.Limit != 3 || counter.Blocked != (left == 0) {
							t.Fatalf("attempt %d counter = %+v", attempt+1, counter)
						}
					}
					if err := device.Reinsert(); err != nil {
						t.Fatal(err)
					}
					_, client = selectedCard(t, device)
					if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, key, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
						t.Fatalf("reset retained authorization with an exhausted reference: %v", err)
					}
				})
			}
		}
	}
}

func credentialAuthorizationPublicKey(t *testing.T, client *piv.Client, slot piv.Slot) *ecdsa.PublicKey {
	t.Helper()
	certificate, err := client.ReadCertificate(slot)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(certificate)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.PublicKey.(*ecdsa.PublicKey)
}

func TestYubiKeyCredentialOperationsConsumePINAlwaysVerification(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		for _, operation := range []string{"change PIN", "wrong current PIN", "unblock PIN", "wrong PUK", "wrong PIN"} {
			t.Run(model+"/"+operation, func(t *testing.T) {
				device, kit := createTestCardFromSpec(t, store.NewMemory(), "credential-pin-always", sim.Spec{Model: model, Slots: map[piv.Slot]sim.Slot{piv.SlotSignature: {Key: piv.AlgECCP256, SyntheticCertificate: true}}})
				_, client := selectedCard(t, device)
				key := credentialAuthorizationPublicKey(t, client, piv.SlotSignature)
				digest := sha256.Sum256([]byte("PIN Always after credential operation"))
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
				currentPIN := kit.PIN()
				var err error
				wantStatus := uint16(iso7816.SwSuccess)
				switch operation {
				case "change PIN":
					err = client.ChangePIN(kit.PIN(), nextTestPIN)
					currentPIN = nextTestPIN
				case "wrong current PIN":
					err = client.ChangePIN(wrongTestPIN, nextTestPIN)
					wantStatus = 0x63c2
				case "unblock PIN":
					err = client.UnblockPIN(kit.PUK(), nextTestPIN)
					currentPIN = nextTestPIN
				case "wrong PUK":
					err = client.UnblockPIN(wrongTestPUK, nextTestPIN)
					wantStatus = 0x63c2
				case "wrong PIN":
					err = client.VerifyPIN(wrongTestPIN)
					wantStatus = 0x63c2
				}
				if wantStatus != iso7816.SwSuccess {
					if !iso7816.IsStatus(err, wantStatus) {
						t.Fatalf("credential refusal: %v, want %04X", err, wantStatus)
					}
				} else if err != nil {
					t.Fatalf("credential operation: %v", err)
				}
				if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotSignature, key, digest[:]); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("credential operation retained PIN Always verification: %v", err)
				}
				if err := client.VerifyPIN(currentPIN); err != nil {
					t.Fatal(err)
				}
				assertP256Signature(t, client, piv.SlotSignature, key, digest)
			})
		}
	}
}
