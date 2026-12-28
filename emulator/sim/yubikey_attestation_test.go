package sim_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyAttestationIdentity(t *testing.T) {
	for _, model := range []string{yubiKey543Model, yubiKey573Model, yubiKey574Model} {
		t.Run(model, func(t *testing.T) {
			device, _ := createTestCard(t, store.NewMemory(), model, "attestation-identity")
			client, rt, _ := selectTestCard(t, device)
			adapter := rt.Adapter.(*yubikey.Adapter)
			revision := device.Info().Revision
			issuer := readAttestationIssuer(t, rt)
			der, err := adapter.ReadCertificate(rt.Session, yubikey.SlotAttestation)
			if err != nil || !bytes.Equal(der, issuer.Raw) {
				t.Fatalf("attestation slot certificate: %v", err)
			}
			data := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: 0xf9, Le: -1}, 0x9000)
			fields, err := iso7816.ParseAllTLV(data)
			if err != nil {
				t.Fatal(err)
			}
			algorithm := iso7816.FindTag(fields, 1)
			template := iso7816.FindTag(fields, 4)
			if algorithm == nil || len(algorithm.Value) != 1 || template == nil {
				t.Fatalf("attestation metadata has no algorithm or public key: %X", data)
			}
			for tag, want := range map[uint][]byte{1: {piv.AlgRSA2048}, 2: {piv.PinPolicyOnce, piv.TouchPolicyNever}, 3: {2}} {
				field := iso7816.FindTag(fields, tag)
				if field == nil || !bytes.Equal(field.Value, want) {
					t.Fatalf("attestation metadata tag %02X = %v, want %X", tag, field, want)
				}
			}
			payload := append(iso7816.EncodeTLV(0x80, algorithm.Value), iso7816.EncodeTLV(0x7f49, template.Value)...)
			public, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, payload))
			if err != nil || !piv.PublicKeysEqual(public, issuer.PublicKey) {
				t.Fatalf("metadata and attestation certificate public keys differ: %v", err)
			}
			public, err = adapter.ReadPublicKey(rt.Session, yubikey.SlotAttestation)
			if err != nil || !piv.PublicKeysEqual(public, issuer.PublicKey) {
				t.Fatalf("read attestation public key through SDK: %v", err)
			}
			view, err := adapter.DescribeSlot(rt.Session, yubikey.SlotAttestation)
			if err != nil || view.KeyState != adapters.SlotStatePresent || !view.CertPresent ||
				view.KeyError != nil || view.CertError != nil || !piv.PublicKeysEqual(view.PublicKey, issuer.PublicKey) {
				t.Fatalf("attestation slot inspection = %+v (%v)", view, err)
			}
			if device.Info().Revision != revision {
				t.Fatal("reading attestation identity changed persisted state")
			}
		})
	}
}

func TestYubiKeyAttestationResponseContinuation(t *testing.T) {
	device, _ := createTestCardFromSpec(t, store.NewMemory(), "attestation-continuation", sim.Spec{
		Model: yubiKey543Model,
		Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256}},
	})
	client, rt, conn := selectTestCard(t, device)
	issuer := readAttestationIssuer(t, rt)
	data, statuses := readAttestationResponse(t, conn, []byte{0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xff, 1, 0})
	der, err := piv.ParseCertificateObjectDER(data)
	if err != nil || !bytes.Equal(der, issuer.Raw) || len(statuses) < 2 {
		t.Fatalf("continued attestation object: statuses %X, error %v", statuses, err)
	}
	data, statuses = readAttestationResponse(t, conn, []byte{0, 0xf7, 0, 0xf9})
	if len(data) != 279 || len(statuses) != 2 || statuses[0] != 0x6117 {
		t.Fatalf("continued F9 metadata: %d bytes, statuses %X", len(data), statuses)
	}
	data, statuses = readAttestationResponse(t, conn, []byte{0, 0xf9, byte(piv.SlotAuthentication), 0})
	if len(statuses) < 2 {
		t.Fatalf("attested certificate did not use GET RESPONSE: %X", statuses)
	}
	public, err := rt.Adapter.(*yubikey.Adapter).ReadPublicKey(rt.Session, piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	assertAttestedKey(t, data, issuer, public)
	if _, err := client.PINStatus(piv.PINTypeCard); err != nil {
		t.Fatalf("PIN status after attestation continuations: %v", err)
	}
}

func TestYubiKey543AttestationWireForms(t *testing.T) {
	device, _ := createTestCardFromSpec(t, store.NewMemory(), "attestation-wire-forms", sim.Spec{
		Model: yubiKey543Model,
		Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256}},
	})
	client, rt, conn := selectTestCard(t, device)
	issuer := readAttestationIssuer(t, rt)
	public, err := rt.Adapter.(*yubikey.Adapter).ReadPublicKey(rt.Session, piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		command []byte
	}{
		{"omitted Le", []byte{0, 0xf9, 0x9a, 0}},
		{"short Le zero", []byte{0, 0xf9, 0x9a, 0, 0}},
		{"short Le one", []byte{0, 0xf9, 0x9a, 0, 1}},
		{"P2 one", []byte{0, 0xf9, 0x9a, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, _ := readAttestationResponse(t, conn, tc.command)
			assertAttestedKey(t, der, issuer, public)
		})
	}
	assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf9, P1: 0x9a, Data: []byte{1}, Le: -1}, 0x6a80)
}

func TestYubiKeyAttestationGeneratedSlots(t *testing.T) {
	for _, model := range []string{yubiKey543Model, yubiKey573Model, yubiKey574Model} {
		t.Run(model, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), model, "attestation-slots")
			_, rt, conn := selectTestCard(t, device)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter := rt.Adapter.(*yubikey.Adapter)
			issuer := readAttestationIssuer(t, rt)
			publicKeys := make(map[piv.Slot]crypto.PublicKey)
			for _, slot := range legacySlots(false) {
				public, err := adapter.GenerateKey(rt.Session, slot, piv.AlgECCP256, 0, 0)
				if err != nil {
					t.Fatalf("generate %s: %v", slot, err)
				}
				publicKeys[slot] = public
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := device.Reinsert(); err != nil {
				t.Fatal(err)
			}
			_, rt, _ = selectTestCard(t, device)
			revision := device.Info().Revision
			for _, slot := range legacySlots(false) {
				der, err := adapter.AttestKey(rt.Session, slot)
				if err != nil {
					t.Fatalf("attest %s without PIN or management authentication: %v", slot, err)
				}
				leaf := assertAttestedKey(t, der, issuer, publicKeys[slot])
				if model == yubiKey543Model && slot == piv.SlotSignature {
					if !leaf.NotBefore.Equal(issuer.NotBefore) || !leaf.NotAfter.Equal(issuer.NotAfter) {
						t.Fatal("attested certificate validity differs from its issuer")
					}
					serial, err := asn1.Marshal(new(big.Int).SetUint64(uint64(device.Info().Serial)))
					if err != nil {
						t.Fatal(err)
					}
					for oid, want := range map[string][]byte{
						"1.3.6.1.4.1.41482.3.3": {5, 4, 3},
						"1.3.6.1.4.1.41482.3.7": serial,
						"1.3.6.1.4.1.41482.3.8": {piv.PinPolicyAlways, piv.TouchPolicyNever},
						"1.3.6.1.4.1.41482.3.9": {3},
					} {
						var got []byte
						for _, extension := range leaf.Extensions {
							if extension.Id.String() == oid {
								got = extension.Value
							}
						}
						if !bytes.Equal(got, want) {
							t.Fatalf("attestation extension %s = %X, want %X", oid, got, want)
						}
					}
				}
			}
			if device.Info().Revision != revision {
				t.Fatal("attesting generated keys changed persisted state")
			}
		})
	}
}

func TestYubiKeyAttestationKeyAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		model      string
		algorithms []byte
	}{
		{yubiKey543Model, []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP384}},
		{yubiKey574Model, []byte{piv.AlgRSA3072, piv.AlgRSA4096, piv.AlgEd25519, piv.AlgX25519}},
	} {
		t.Run(tc.model, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), tc.model, "attestation-algorithms")
			_, rt, _ := selectTestCard(t, device)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter := rt.Adapter.(*yubikey.Adapter)
			issuer := readAttestationIssuer(t, rt)
			for _, algorithm := range tc.algorithms {
				public, err := adapter.GenerateKey(rt.Session, piv.SlotAuthentication, algorithm, 0, 0)
				if err != nil {
					t.Fatalf("generate algorithm %02X: %v", algorithm, err)
				}
				der, err := adapter.AttestKey(rt.Session, piv.SlotAuthentication)
				if err != nil {
					t.Fatalf("attest algorithm %02X: %v", algorithm, err)
				}
				assertAttestedKey(t, der, issuer, public)
			}
		})
	}
}

func TestYubiKeyAttestationRejectsEmptyAndImportedKeys(t *testing.T) {
	for _, model := range []string{yubiKey543Model, yubiKey574Model} {
		t.Run(model, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), model, "attestation-rejections")
			_, rt, _ := selectTestCard(t, device)
			adapter := rt.Adapter.(*yubikey.Adapter)
			if _, err := adapter.AttestKey(rt.Session, piv.SlotAuthentication); !iso7816.IsStatus(err, iso7816.SwWrongData) {
				t.Fatalf("empty slot attestation: %v", err)
			}
			assertLifecycleStatus(t, rt.Session.Client, &iso7816.Command{Ins: 0xf9, P1: byte(piv.SlotAuthentication), Le: 256}, 0x6a80)
			for _, slot := range []piv.Slot{piv.SlotManagement, yubikey.SlotAttestation} {
				assertLifecycleStatus(t, rt.Session.Client, &iso7816.Command{Ins: 0xf9, P1: byte(slot), Le: -1}, 0x6a80)
			}
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			if err := adapter.ImportKey(rt.Session, piv.SlotAuthentication, piv.AlgECCP256, lifecycleP256Key(t), 0, 0); err != nil {
				t.Fatal(err)
			}
			revision := device.Info().Revision
			if _, err := adapter.AttestKey(rt.Session, piv.SlotAuthentication); !iso7816.IsStatus(err, iso7816.SwWrongData) {
				t.Fatalf("imported slot attestation: %v", err)
			}
			assertLifecycleStatus(t, rt.Session.Client, &iso7816.Command{Ins: 0xf9, P1: byte(piv.SlotAuthentication), Le: 256}, 0x6a80)
			if device.Info().Revision != revision {
				t.Fatal("rejected attestation changed the imported key state")
			}
		})
	}
}

func TestYubiKeyAttestationSurvivesReopenAndRestore(t *testing.T) {
	for _, backend := range []string{"memory", "filesystem"} {
		t.Run(backend, func(t *testing.T) {
			repo := consumerRepository(t, backend)
			device, kit := createTestCard(t, repo, yubiKey543Model, "attestation-persistence")
			_, rt, _ := selectTestCard(t, device)
			issuer := readAttestationIssuer(t, rt)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter := rt.Adapter.(*yubikey.Adapter)
			public, err := adapter.GenerateKey(rt.Session, piv.SlotAuthentication, piv.AlgECCP256, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, "attestation-persistence")
			_, rt, conn := selectTestCard(t, device)
			if got := readAttestationIssuer(t, rt); !bytes.Equal(got.Raw, issuer.Raw) {
				t.Fatal("reopening the card changed its attestation identity")
			}
			der, err := adapter.AttestKey(rt.Session, piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			assertAttestedKey(t, der, issuer, public)
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := device.RestoreInitial(); err != nil {
				t.Fatal(err)
			}
			_, rt, _ = selectTestCard(t, device)
			if got := readAttestationIssuer(t, rt); !bytes.Equal(got.Raw, issuer.Raw) {
				t.Fatal("restoring the initial state changed the attestation identity")
			}
			if _, err := adapter.AttestKey(rt.Session, piv.SlotAuthentication); !iso7816.IsStatus(err, iso7816.SwWrongData) {
				t.Fatalf("restored empty slot attestation: %v", err)
			}
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			public, err = adapter.GenerateKey(rt.Session, piv.SlotAuthentication, piv.AlgECCP256, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			der, err = adapter.AttestKey(rt.Session, piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			assertAttestedKey(t, der, issuer, public)
		})
	}
}

func TestLegacyYubiKeyAttestationUnsupported(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model} {
		t.Run(model, func(t *testing.T) {
			device, _ := createTestCard(t, store.NewMemory(), model, "attestation-unsupported")
			client, _, _ := selectTestCard(t, device)
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: 0xf9, Le: -1}, 0x6d00)
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf9, P1: byte(piv.SlotAuthentication), Le: -1}, 0x6d00)
			if _, err := client.GetData(0x5fff01); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("missing legacy attestation object: %v", err)
			}
		})
	}
}

func readAttestationIssuer(t *testing.T, rt *adapters.Runtime) *x509.Certificate {
	t.Helper()
	der, err := rt.Adapter.(*yubikey.Adapter).AttestationCertificate(rt.Session)
	if err != nil {
		t.Fatalf("read attestation certificate: %v", err)
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse attestation certificate: %v", err)
	}
	return issuer
}

func assertAttestedKey(t *testing.T, der []byte, issuer *x509.Certificate, public crypto.PublicKey) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse attested certificate: %v", err)
	}
	issuerPublic, err := piv.CertificateSubjectPublicKey(issuer)
	if err != nil {
		t.Fatal(err)
	}
	if key, opaque := issuerPublic.(*piv.OpaquePublicKey); opaque && piv.IsMLDSAAlgorithm(key.Algorithm) {
		var envelope struct {
			TBS       asn1.RawValue
			Algorithm pkix.AlgorithmIdentifier
			Signature asn1.BitString
		}
		rest, err := asn1.Unmarshal(der, &envelope)
		oid, _ := piv.MLDSAOIDForAlgorithm(key.Algorithm)
		if err != nil || len(rest) != 0 || !envelope.Algorithm.Algorithm.Equal(oid) || len(envelope.Algorithm.Parameters.FullBytes) != 0 {
			t.Fatalf("ML-DSA attestation signature algorithm: %v", err)
		}
		if err := piv.VerifyMLDSASignature(key.Algorithm, key.Raw, leaf.RawTBSCertificate, leaf.Signature); err != nil {
			t.Fatalf("ML-DSA attestation signature: %v", err)
		}
	} else if err := leaf.CheckSignatureFrom(issuer); err != nil {
		t.Fatalf("attestation signature: %v", err)
	}
	got, err := piv.CertificateSubjectPublicKey(leaf)
	if err != nil || !piv.PublicKeysEqual(got, public) {
		t.Fatalf("attested public key differs from slot key: %v", err)
	}
	return leaf
}

func readAttestationResponse(t *testing.T, conn *sim.Conn, command []byte) ([]byte, []uint16) {
	t.Helper()
	var data []byte
	var statuses []uint16
	for range 8 {
		raw, err := conn.Transmit(command)
		if err != nil {
			t.Fatalf("attestation exchange: %v", err)
		}
		response, err := iso7816.ParseResponse(raw)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, response.Data...)
		status := response.StatusWord()
		statuses = append(statuses, status)
		if status == iso7816.SwSuccess {
			return data, statuses
		}
		if status>>8 != 0x61 {
			t.Fatalf("attestation response status %04X", status)
		}
		command = []byte{0, 0xc0, 0, 0, byte(status)}
	}
	t.Fatal("attestation response required more than eight exchanges")
	return nil, nil
}
