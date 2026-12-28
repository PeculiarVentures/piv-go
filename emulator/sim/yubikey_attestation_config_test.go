package sim_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyAttestationAlgorithmSpecJSON(t *testing.T) {
	for _, tc := range []struct {
		name      string
		algorithm byte
	}{
		{"rsa2048", piv.AlgRSA2048},
		{"p256", piv.AlgECCP256},
		{"p384", piv.AlgECCP384},
		{"mldsa87", piv.AlgMLDSA87},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := sim.Spec{Model: yubiKey543Model, AttestationAlgorithm: tc.algorithm}
			encoded, err := json.Marshal(spec)
			if err != nil || !bytes.Contains(encoded, []byte(`"attestationAlgorithm":"`+tc.name+`"`)) {
				t.Fatalf("attestation algorithm JSON = %s (%v)", encoded, err)
			}
			var decoded sim.Spec
			if err := json.Unmarshal(encoded, &decoded); err != nil || decoded.AttestationAlgorithm != tc.algorithm {
				t.Fatalf("decoded attestation algorithm = %02X (%v)", decoded.AttestationAlgorithm, err)
			}
		})
	}
	for _, invalid := range []string{
		`{"model":"yubikey-5c-nfc-5.4.3","attestationAlgorithm":"x25519"}`,
		`{"model":"yubikey-5c-nfc-5.4.3","attestationAlgorithm":null}`,
		`{"model":"yubikey-5c-nfc-5.4.3","attestationAlgorithm":"p256","attestationAlgorithm":"p384"}`,
	} {
		var spec sim.Spec
		if err := json.Unmarshal([]byte(invalid), &spec); err == nil {
			t.Fatalf("invalid attestation configuration accepted: %s", invalid)
		}
	}
}

func TestYubiKeyConfiguredAttestationIssuer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		algorithm byte
		signature x509.SignatureAlgorithm
	}{
		{"rsa2048", piv.AlgRSA2048, x509.SHA256WithRSA},
		{"p256", piv.AlgECCP256, x509.ECDSAWithSHA256},
		{"p384", piv.AlgECCP384, x509.ECDSAWithSHA256},
		{"mldsa87", piv.AlgMLDSA87, x509.UnknownSignatureAlgorithm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "configured-attestation", sim.Spec{
				Model: yubiKey543Model, AttestationAlgorithm: tc.algorithm,
			})
			client, rt, _ := selectTestCard(t, device)
			issuer := readAttestationIssuer(t, rt)
			issuerPublic, err := piv.CertificateSubjectPublicKey(issuer)
			if err != nil {
				t.Fatal(err)
			}
			algorithm, err := piv.PublicKeyAlgorithm(issuerPublic)
			if err != nil || algorithm != tc.algorithm {
				t.Fatalf("issuer algorithm = %02X (%v), want %02X", algorithm, err, tc.algorithm)
			}
			metadata := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: 0xf9, Le: -1}, 0x9000)
			fields, err := iso7816.ParseAllTLV(metadata)
			if err != nil {
				t.Fatal(err)
			}
			for tag, want := range map[uint][]byte{1: {tc.algorithm}, 2: {piv.PinPolicyOnce, piv.TouchPolicyNever}, 3: {2}} {
				field := iso7816.FindTag(fields, tag)
				if field == nil || !bytes.Equal(field.Value, want) {
					t.Fatalf("F9 metadata tag %02X = %v, want %X", tag, field, want)
				}
			}
			template := iso7816.FindTag(fields, 4)
			if template == nil {
				t.Fatal("F9 metadata contains no public key")
			}
			payload := append(iso7816.EncodeTLV(0x80, []byte{tc.algorithm}), iso7816.EncodeTLV(0x7f49, template.Value)...)
			metadataPublic, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, payload))
			if err != nil || !piv.PublicKeysEqual(metadataPublic, issuerPublic) {
				t.Fatalf("configured issuer and metadata public keys differ: %v", err)
			}
			adapter := rt.Adapter.(*yubikey.Adapter)
			sdkPublic, err := adapter.ReadPublicKey(rt.Session, yubikey.SlotAttestation)
			if err != nil || !piv.PublicKeysEqual(sdkPublic, issuerPublic) {
				t.Fatalf("configured F9 public key through SDK: %v", err)
			}
			view, err := adapter.DescribeSlot(rt.Session, yubikey.SlotAttestation)
			if err != nil || view.KeyError != nil || view.CertError != nil || !view.CertPresent || !piv.PublicKeysEqual(view.PublicKey, issuerPublic) {
				t.Fatalf("configured F9 slot inspection = %+v (%v)", view, err)
			}
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			public, err := adapter.GenerateKey(rt.Session, piv.SlotAuthentication, piv.AlgECCP256, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			der, err := adapter.AttestKey(rt.Session, piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			leaf := assertAttestedKey(t, der, issuer, public)
			if !piv.IsMLDSAAlgorithm(tc.algorithm) && leaf.SignatureAlgorithm != tc.signature {
				t.Fatalf("leaf signature algorithm = %s, want %s", leaf.SignatureAlgorithm, tc.signature)
			}
		})
	}
}

func TestYubiKeyAttestationConfigurationRejectsUnsupportedChoices(t *testing.T) {
	for _, tc := range []struct {
		name      string
		model     string
		algorithm byte
	}{
		{"NEO", neoModel, piv.AlgECCP256},
		{"YubiKey 4", yubiKey4Model, piv.AlgECCP256},
		{"Fusion", fusionModel, piv.AlgECCP256},
		{"Ed25519 issuer", yubiKey543Model, piv.AlgEd25519},
		{"X25519 issuer", yubiKey574Model, piv.AlgX25519},
		{"unknown issuer", yubiKey543Model, 0xff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, err := sim.Create(t.Context(), store.NewMemory(), "unsupported-attestation", sim.Spec{
				Model: tc.model, AttestationAlgorithm: tc.algorithm,
			}, nil)
			if device != nil {
				device.Close()
			}
			if err == nil {
				t.Fatal("unsupported model accepted an attestation issuer configuration")
			}
		})
	}
}

func TestYubiKeyConfiguredAttestationPersistence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		algorithm byte
	}{
		{"p256", piv.AlgECCP256},
		{"p384", piv.AlgECCP384},
		{"mldsa87", piv.AlgMLDSA87},
	} {
		for _, backend := range []string{"memory", "filesystem"} {
			t.Run(tc.name+"/"+backend, func(t *testing.T) {
				repo := consumerRepository(t, backend)
				device, _ := createTestCardFromSpec(t, repo, "issuer-persistence", sim.Spec{
					Model: yubiKey543Model, AttestationAlgorithm: tc.algorithm,
					Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256}},
				})
				_, rt, _ := selectTestCard(t, device)
				issuer := readAttestationIssuer(t, rt)
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}
				device = reopenTestCard(t, repo, "issuer-persistence")
				for _, restore := range []bool{false, true} {
					if restore {
						if err := device.RestoreInitial(); err != nil {
							t.Fatal(err)
						}
					}
					_, rt, conn := selectTestCard(t, device)
					if got := readAttestationIssuer(t, rt); !bytes.Equal(got.Raw, issuer.Raw) {
						t.Fatalf("configured issuer changed after restore=%t", restore)
					}
					adapter := rt.Adapter.(*yubikey.Adapter)
					public, err := adapter.ReadPublicKey(rt.Session, piv.SlotAuthentication)
					if err != nil {
						t.Fatal(err)
					}
					der, err := adapter.AttestKey(rt.Session, piv.SlotAuthentication)
					if err != nil {
						t.Fatal(err)
					}
					assertAttestedKey(t, der, issuer, public)
					if err := conn.Close(); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

func TestDefaultAttestationSnapshotOmitsAlgorithm(t *testing.T) {
	repo := store.NewMemory()
	device, _ := createTestCard(t, repo, yubiKey543Model, "old-attestation-snapshot")
	_, rt, _ := selectTestCard(t, device)
	issuer := readAttestationIssuer(t, rt)
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	lease, err := repo.Open(t.Context(), "old-attestation-snapshot")
	if err != nil {
		t.Fatal(err)
	}
	_, data, err := lease.Load()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bytes.ToLower(data), []byte("attestationalgorithm")) {
		t.Fatal("default issuer added an algorithm selector to the old snapshot layout")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, "old-attestation-snapshot")
	_, rt, _ = selectTestCard(t, device)
	if got := readAttestationIssuer(t, rt); !bytes.Equal(got.Raw, issuer.Raw) {
		t.Fatal("opening a snapshot without an issuer selector changed the default identity")
	}
}
