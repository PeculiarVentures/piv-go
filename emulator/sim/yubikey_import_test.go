package sim_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"math/big"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestQualifiedYubiKeyImportedAlgorithmsAllSlots(t *testing.T) {
	for _, algorithm := range []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP384} {
		private := qualifiedImportKey(t, algorithm)
		for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
			if model == neoModel && algorithm == piv.AlgECCP384 {
				continue
			}
			t.Run(fmt.Sprintf("%s/%02X", model, algorithm), func(t *testing.T) {
				repo := store.NewMemory()
				const id = "qualified-import-all-slots"
				device, kit := createTestCardFromSpec(t, repo, id, sim.Spec{Model: model})
				_, runtime, _ := selectTestCard(t, device)
				adapter := runtime.Adapter.(*yubikey.Adapter)
				adapters.WithManagementCredentials(0, kit.MGM())(runtime.Session)
				slots := legacySlots(model == neoModel)
				for _, slot := range slots {
					if err := adapter.ImportKey(runtime.Session, slot, algorithm, private, 0, 0); err != nil {
						t.Fatalf("import in slot %s: %v", slot, err)
					}
					got, err := adapter.ReadPublicKey(runtime.Session, slot)
					if err != nil || !piv.PublicKeysEqual(got, private.Public()) {
						t.Fatalf("read imported public key in slot %s: %v", slot, err)
					}
					assertLifecycleOrigin(t, runtime.Session.Client, slot, model != yubiKey543Model, 2)
				}
				if algorithm != piv.AlgECCP384 {
					var chained bool
					for _, event := range device.Events() {
						if event.Class == sim.CommandImportKey && event.Header != nil && event.Header.CLA == 0x10 {
							chained = true
							if event.RevisionAfter != event.RevisionBefore {
								t.Fatal("intermediate RSA import frame published a snapshot")
							}
							if event.SW != iso7816.SwSuccess {
								t.Fatal("intermediate RSA import frame failed")
							}
						}
					}
					if !chained {
						t.Fatal("SDK RSA import did not use command chaining")
					}
				}
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}
				device = reopenTestCard(t, repo, id)
				client, runtime, _ := selectTestCard(t, device)
				for _, slot := range slots {
					got, err := adapter.ReadPublicKey(runtime.Session, slot)
					if err != nil || !piv.PublicKeysEqual(got, private.Public()) {
						t.Fatalf("reopened public key in slot %s: %v", slot, err)
					}
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatal(err)
					}
					verifyQualifiedImportedSignature(t, client, slot, algorithm, private.Public())
				}
			})
		}
	}
}

func qualifiedImportKey(t *testing.T, algorithm byte) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	switch algorithm {
	case piv.AlgRSA1024:
		key, err = rsa.GenerateKey(rand.Reader, 1024)
	case piv.AlgRSA2048:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case piv.AlgECCP256:
		key = lifecycleP256Key(t)
	case piv.AlgECCP384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		t.Fatalf("unexpected import algorithm %02X", algorithm)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func verifyQualifiedImportedSignature(t *testing.T, client *piv.Client, slot piv.Slot, algorithm byte, public crypto.PublicKey) {
	t.Helper()
	digest := sha256.Sum256([]byte("piv-go imported key after reopening"))
	switch key := public.(type) {
	case *rsa.PublicKey:
		signature, err := client.SignRSA(algorithm, slot, key, digest[:], piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256})
		if err != nil {
			t.Fatalf("RSA signature in %s: %v", slot, err)
		}
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
			t.Fatalf("verify RSA signature in %s: %v", slot, err)
		}
	case *ecdsa.PublicKey:
		signature, err := client.SignECDSA(algorithm, slot, key, digest[:])
		if err != nil || !ecdsa.VerifyASN1(key, digest[:], signature) {
			t.Fatalf("ECDSA signature in %s: %v", slot, err)
		}
	default:
		t.Fatalf("unexpected imported public key type %T", public)
	}
}

func TestNEORejectedImportsPreserveExistingKey(t *testing.T) {
	device, kit := createTestCardFromSpec(t, store.NewMemory(), "neo-rejected-import", sim.Spec{
		Model: neoModel,
		Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
	})
	client, runtime, _ := selectTestCard(t, device)
	adapter := runtime.Adapter.(*yubikey.Adapter)
	original, err := adapter.ReadPublicKey(runtime.Session, piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := client.ReadCertificate(piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	before := device.Info().Revision
	algorithms := []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384}
	keys := make([]crypto.Signer, len(algorithms))
	for i, algorithm := range algorithms {
		keys[i] = qualifiedImportKey(t, algorithm)
		if err := client.ImportKey(0x95, algorithm, keys[i], 0, 0); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
			t.Fatalf("unauthenticated NEO retired import for algorithm %02X: %v", algorithm, err)
		}
		if _, err := client.GenerateKeyPair(0x95, algorithm); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
			t.Fatalf("unauthenticated NEO retired generation for algorithm %02X: %v", algorithm, err)
		}
		if algorithm == piv.AlgECCP384 {
			if err := client.ImportKey(piv.SlotAuthentication, algorithm, keys[i], 0, 0); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("unauthenticated NEO primary P-384 import: %v", err)
			}
		}
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	for i, algorithm := range algorithms {
		private := keys[i]
		if algorithm == piv.AlgECCP384 {
			for _, slot := range legacySlots(true) {
				if err := client.ImportKey(slot, algorithm, private, 0, 0); !iso7816.IsStatus(err, iso7816.SwWrongData) {
					t.Fatalf("NEO P-384 import in %s: %v", slot, err)
				}
				if _, err := client.GenerateKeyPair(slot, algorithm); !iso7816.IsStatus(err, iso7816.SwWrongData) {
					t.Fatalf("NEO P-384 generation in %s: %v", slot, err)
				}
			}
		}
		for slot := piv.Slot(0x82); piv.IsRetiredSlot(slot); slot++ {
			if err := client.ImportKey(slot, algorithm, private, 0, 0); !iso7816.IsStatus(err, iso7816.SwWrongData) {
				t.Fatalf("NEO algorithm %02X import in %s: %v", algorithm, slot, err)
			}
			if _, err := client.GenerateKeyPair(slot, algorithm); !iso7816.IsStatus(err, 0x6b00) {
				t.Fatalf("NEO algorithm %02X generation in %s: %v", algorithm, slot, err)
			}
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
		}
	}
	if device.Info().Revision != before {
		t.Fatal("unsupported NEO imports or generation changed persisted state")
	}
	if got, err := client.ReadCertificate(piv.SlotAuthentication); err != nil || !bytes.Equal(got, certificate) {
		t.Fatalf("unsupported imports changed the existing certificate: %v", err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	verifyQualifiedImportedSignature(t, client, piv.SlotAuthentication, piv.AlgECCP256, original)
}

func qualifiedRSAImportData(key *rsa.PrivateKey) []byte {
	key.Precompute()
	width := key.Size() / 2
	var data []byte
	for i, part := range []*big.Int{key.Primes[0], key.Primes[1], key.Precomputed.Dp, key.Precomputed.Dq, key.Precomputed.Qinv} {
		data = append(data, iso7816.EncodeTLV(uint(i+1), part.FillBytes(make([]byte, width)))...)
	}
	return data
}

func assertQualifiedImportData(t *testing.T, client *piv.Client, algorithm byte, data []byte, status uint16) {
	t.Helper()
	const chunkSize = 216
	for len(data) > chunkSize {
		assertLifecycleStatus(t, client, &iso7816.Command{
			Cla: 0x10, Ins: piv.InsImportKey, P1: algorithm, P2: byte(piv.SlotAuthentication), Data: data[:chunkSize], Le: -1,
		}, iso7816.SwSuccess)
		data = data[chunkSize:]
	}
	assertLifecycleStatus(t, client, &iso7816.Command{
		Ins: piv.InsImportKey, P1: algorithm, P2: byte(piv.SlotAuthentication), Data: data, Le: -1,
	}, status)
}

func TestQualifiedYubiKeyMalformedImportsPreserveExistingKey(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model, yubiKey543Model} {
		t.Run(model, func(t *testing.T) {
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "malformed-key-import", sim.Spec{
				Model: model,
				Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
			})
			client, runtime, _ := selectTestCard(t, device)
			adapter := runtime.Adapter.(*yubikey.Adapter)
			original, err := adapter.ReadPublicKey(runtime.Session, piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			certificate, err := client.ReadCertificate(piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			algorithms := []byte{piv.AlgRSA1024, piv.AlgRSA2048}
			if model != neoModel {
				algorithms = append(algorithms, piv.AlgECCP384)
			}
			for _, algorithm := range algorithms {
				private := qualifiedImportKey(t, algorithm)
				var data []byte
				switch key := private.(type) {
				case *rsa.PrivateKey:
					data = qualifiedRSAImportData(key)
				case *ecdsa.PrivateKey:
					data = iso7816.EncodeTLV(0x06, key.D.FillBytes(make([]byte, 48)))
				}
				fields, err := iso7816.ParseAllTLV(data)
				if err != nil {
					t.Fatal(err)
				}
				first := iso7816.EncodeTLV(fields[0].Tag, fields[0].Value)
				last := fields[len(fields)-1]
				prefix := data[:len(data)-len(iso7816.EncodeTLV(last.Tag, last.Value))]
				type invalidImport struct {
					name string
					data []byte
				}
				malformed := []invalidImport{
					{"missing component", bytes.Clone(prefix)},
					{"short first component", append(iso7816.EncodeTLV(fields[0].Tag, fields[0].Value[1:]), data[len(first):]...)},
					{"duplicate component", append(bytes.Clone(data), first...)},
					{"duplicate PIN policy", append(bytes.Clone(data), byte(piv.TagPinPolicy), 1, 1, byte(piv.TagPinPolicy), 1, 2)},
					{"invalid PIN policy", append(bytes.Clone(data), byte(piv.TagPinPolicy), 1, 4)},
				}
				if algorithm == piv.AlgECCP384 {
					malformed = append(malformed,
						invalidImport{"zero scalar", iso7816.EncodeTLV(0x06, make([]byte, 48))},
						invalidImport{"out of range scalar", iso7816.EncodeTLV(0x06, bytes.Repeat([]byte{0xff}, 48))},
					)
				} else {
					malformed = append(malformed, invalidImport{"invalid CRT coefficient", append(bytes.Clone(prefix), iso7816.EncodeTLV(last.Tag, make([]byte, len(last.Value)))...)})
				}
				before := device.Info().Revision
				for _, tc := range malformed {
					t.Run(fmt.Sprintf("%02X/%s", algorithm, tc.name), func(t *testing.T) {
						if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
							t.Fatal(err)
						}
						assertQualifiedImportData(t, client, algorithm, tc.data, iso7816.SwWrongData)
						if device.Info().Revision != before {
							t.Fatal("malformed import changed persisted state")
						}
						if got, err := client.ReadCertificate(piv.SlotAuthentication); err != nil || !bytes.Equal(got, certificate) {
							t.Fatalf("malformed import changed certificate: %v", err)
						}
						if err := client.VerifyPIN(kit.PIN()); err != nil {
							t.Fatal(err)
						}
						verifyQualifiedImportedSignature(t, client, piv.SlotAuthentication, piv.AlgECCP256, original)
					})
				}
			}
		})
	}
}
