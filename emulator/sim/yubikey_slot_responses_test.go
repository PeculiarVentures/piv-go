package sim_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestLegacyYubiKeyCHUIDWriteSurvivesReopen(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model} {
		t.Run(model, func(t *testing.T) {
			repo := consumerRepository(t, "filesystem")
			const id = "chuid-write"
			original := testArtifact(t, "chuid.tlv")
			device, kit := createTestCardFromSpec(t, repo, id, sim.Spec{
				Model: model, Objects: map[uint][]byte{piv.ObjectCHUID: original},
			})
			_, client := selectedCard(t, device)
			value := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x34, []byte("20991231")))
			revision := device.Info().Revision
			if err := client.PutData(piv.ObjectCHUID, value); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("unauthorized CHUID write: %v", err)
			}
			if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, original) {
				t.Fatal("unauthorized write changed CHUID")
			}
			if device.Info().Revision != revision {
				t.Fatal("unauthorized write changed persisted state")
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			if err := client.PutData(piv.ObjectCHUID, value); err != nil {
				t.Fatalf("authorized CHUID write: %v", err)
			}
			if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, value) {
				t.Fatal("authorized write did not update CHUID")
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			_, client = selectedCard(t, device)
			if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, value) {
				t.Fatal("CHUID did not survive reopening")
			}
			revision = device.Info().Revision
			if err := client.PutData(piv.ObjectCHUID, original); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("reopen retained management authorization: %v", err)
			}
			if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, value) || device.Info().Revision != revision {
				t.Fatal("refused write after reopening changed CHUID or revision")
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			if err := client.PutData(piv.ObjectCHUID, []byte{0x53, 0}); err != nil {
				t.Fatalf("clear CHUID: %v", err)
			}
			if _, err := client.GetData(piv.ObjectCHUID); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("cleared CHUID: %v", err)
			}
		})
	}
}

func TestMeasuredYubiKeyEmptySigningSlotResponses(t *testing.T) {
	for _, tc := range []struct {
		model  string
		status uint16
	}{{neoModel, 0x6b00}, {yubiKey4Model, iso7816.SwWrongData}, {yubiKey543Model, iso7816.SwWrongData}} {
		t.Run(tc.model, func(t *testing.T) {
			chuid := testArtifact(t, "chuid.tlv")
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "empty-signing", sim.Spec{
				Model: tc.model, Objects: map[uint][]byte{piv.ObjectCHUID: chuid},
			})
			_, client := selectedCard(t, device)
			digest := sha256.Sum256([]byte("empty signing slot"))
			for _, verified := range []bool{false, true} {
				if verified {
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatal(err)
					}
				}
				revision := device.Info().Revision
				for _, slot := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth} {
					for _, algorithm := range []byte{piv.AlgECCP256, piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP384} {
						if algorithm == piv.AlgECCP384 && tc.model == neoModel {
							continue
						}
						challenge := digest[:]
						if algorithm == piv.AlgRSA1024 {
							challenge = make([]byte, 128)
						} else if algorithm == piv.AlgRSA2048 {
							challenge = make([]byte, 256)
						}
						if _, err := client.Authenticate(algorithm, slot, challenge); !iso7816.IsStatus(err, tc.status) {
							t.Fatalf("empty slot %s algorithm %02X verified=%t: %v, want %04X", slot, algorithm, verified, err, tc.status)
						}
					}
					if _, err := client.ReadCertificate(slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
						t.Fatalf("certificate after empty-slot refusal in %s: %v", slot, err)
					}
					if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, chuid) {
						t.Fatal("empty-slot refusal affected CHUID")
					}
				}
				if device.Info().Revision != revision {
					t.Fatal("empty-slot refusal changed persisted state")
				}
			}
		})
	}
}

func TestYubiKey5ECDHAlternateTemplatesAndSlotRefusals(t *testing.T) {
	// The 5.7.x expectations are derived until measured on those firmwares.
	for _, model := range []string{yubiKey543Model, yubiKey573Model, yubiKey574Model} {
		for _, algorithm := range []byte{piv.AlgECCP256, piv.AlgECCP384} {
			t.Run(fmt.Sprintf("%s/%02X", model, algorithm), func(t *testing.T) {
				device, kit := createTestCard(t, store.NewMemory(), model, "ecdh-templates")
				client, runtime, conn := selectTestCard(t, device)
				const slot = piv.SlotKeyManagement
				public := agreementTestPublicKey(t, runtime, kit, slot, algorithm, true)
				peer, want := yubiKey57AgreementPeer(t, algorithm, public)
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
				revision := device.Info().Revision
				canonical := privateOperationAPDU(algorithm, slot, true, 0x85, peer)
				withoutPlaceholder := privateOperationAPDU(algorithm, slot, false, 0x85, peer)
				latePlaceholder := privateOperationAPDU(algorithm, slot, false, 0x85, peer)
				latePlaceholder.Data = iso7816.EncodeTLV(0x7c, append(iso7816.EncodeTLV(0x85, peer), iso7816.EncodeTLV(0x82, nil)...))
				for _, command := range []*iso7816.Command{canonical, withoutPlaceholder, latePlaceholder} {
					if got := privateOperationOutput(t, conn, command); !bytes.Equal(got, want) {
						t.Fatal("ECDH result differs from independent host calculation")
					}
				}
				for _, fields := range [][]byte{
					append(iso7816.EncodeTLV(0x85, peer), 0x82, 0, 0x82, 0),
					append(iso7816.EncodeTLV(0x85, peer), 0x82, 1, 0),
				} {
					command := privateOperationAPDU(algorithm, slot, false, 0x85, peer)
					command.Data = iso7816.EncodeTLV(0x7c, fields)
					assertAPDUStatus(t, conn, command, iso7816.SwWrongData)
				}
				otherAlgorithm := byte(piv.AlgECCP384)
				otherCurve := ecdh.P384()
				if algorithm == piv.AlgECCP384 {
					otherAlgorithm = piv.AlgECCP256
					otherCurve = ecdh.P256()
				}
				otherPeer, err := otherCurve.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				assertAPDUStatus(t, conn, privateOperationAPDU(otherAlgorithm, slot, true, 0x85, otherPeer.PublicKey().Bytes()), iso7816.SwWrongData)
				assertAPDUStatus(t, conn, privateOperationAPDU(algorithm, piv.SlotAuthentication, true, 0x85, peer), iso7816.SwWrongData)
				if got := privateOperationOutput(t, conn, canonical); !bytes.Equal(got, want) {
					t.Fatal("slot refusal affected the original agreement key")
				}
				if device.Info().Revision != revision {
					t.Fatal("ECDH request or slot refusal changed persisted state")
				}
			})
		}
	}
}
