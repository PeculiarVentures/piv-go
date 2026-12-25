package sim_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionCryptoLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name      string
		algorithm byte
		slot      piv.Slot
		mirror    uint
	}{
		{"RSA-2048 in 9A", piv.AlgRSA2048, piv.SlotAuthentication, 0xfff305},
		{"RSA-2048", piv.AlgRSA2048, piv.SlotKeyManagement, 0xfff30b},
		{"P-256", piv.AlgECCP256, piv.SlotSignature, 0xfff30a},
		{"P-384", piv.AlgECCP384, piv.SlotCardAuth, 0xfff301},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const id = "fusion-crypto"
			repo := store.NewMemory()
			dev, kit := createTestCard(t, repo, "fusion-public@1", id)
			client, rt, _ := selectTestCard(t, dev)
			adapter := rt.Adapter.(*safenet.Adapter)
			adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(rt.Session)
			if _, err := client.GenerateKeyPair(tc.slot, tc.algorithm); !iso7816.IsStatus(err, 0x6982) {
				t.Fatalf("unauthorized generation: %v", err)
			}
			unprepared := map[byte]uint16{piv.AlgECCP256: 0x6985, piv.AlgECCP384: 0x6a80}
			if status, ok := unprepared[tc.algorithm]; ok {
				if err := rt.Session.AuthenticateManagementKey(adapter); err != nil {
					t.Fatal(err)
				}
				if _, err := client.GenerateKeyPair(tc.slot, tc.algorithm); !iso7816.IsStatus(err, status) {
					t.Fatalf("%s generation without prepared parameters: %v", tc.name, err)
				}
			}

			key, err := adapter.GenerateKey(rt.Session, tc.slot, tc.algorithm, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			if algorithm, err := piv.PublicKeyAlgorithm(key); err != nil || algorithm != tc.algorithm {
				t.Fatalf("generated algorithm %02X, want %02X (%v)", algorithm, tc.algorithm, err)
			}
			assertStoredKey := func() {
				t.Helper()
				got, err := adapter.ReadPublicKey(rt.Session, tc.slot)
				if err != nil || !piv.PublicKeysEqual(got, key) {
					t.Fatalf("stored public key mismatch: %v", err)
				}
			}
			assertStoredKey()
			if err := checkFusionSignature(client, tc.algorithm, tc.slot, key); !iso7816.IsStatus(err, 0x6982) {
				t.Fatalf("signing without a PIN: %v", err)
			}
			verifyAfterPIN := func() {
				t.Helper()
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
				if err := checkFusionSignature(client, tc.algorithm, tc.slot, key); err != nil {
					t.Fatal(err)
				}
			}
			verifyAfterPIN()

			cert := fusionTestCertificate(t, key)
			if err := adapter.PutCertificate(rt.Session, tc.slot, cert); err != nil {
				t.Fatal(err)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			dev = reopenTestCard(t, repo, id)
			client, rt, _ = selectTestCard(t, dev)
			adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(rt.Session)
			stored, err := client.ReadCertificate(tc.slot)
			if err != nil || !bytes.Equal(stored, cert) {
				t.Fatalf("certificate after reopen: %v", err)
			}
			standard, err := piv.ObjectIDForSlot(tc.slot)
			if err != nil {
				t.Fatal(err)
			}
			assertFusionObjectPair(t, client, standard, tc.mirror, true)
			verifyAfterPIN()

			if err := adapter.DeleteCertificate(rt.Session, tc.slot); err != nil {
				t.Fatal(err)
			}
			slot, err := adapter.DescribeSlot(rt.Session, tc.slot)
			if err != nil || slot.CertState != adapters.SlotStateAbsent {
				t.Fatalf("certificate state after certificate-only deletion = %v, %v", slot.CertState, err)
			}
			assertStoredKey()
			verifyAfterPIN()

			result, err := adapter.DeleteKeyWithResult(rt.Session, tc.slot)
			if err != nil || result.Outcome != adapters.KeyDeletionPhysical {
				t.Fatalf("delete key: %+v, %v", result, err)
			}
			if saved := readSavedFusion(t, dev, repo, id); len(saved.Current.FusionGeneration) != 0 {
				t.Fatal("generated private key or generation object survived deletion")
			}
			dev = reopenTestCard(t, repo, id)
			client, _, _ = selectTestCard(t, dev)
			assertFusionObjectPair(t, client, standard, tc.mirror, false)
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			if err := checkFusionSignature(client, tc.algorithm, tc.slot, key); !iso7816.IsStatus(err, 0x6a86) {
				t.Fatalf("signing after key deletion: %v", err)
			}
		})
	}
}

func TestFusionResetGeneratedKeyPersistsPartialClear(t *testing.T) {
	for _, tc := range []struct {
		name           string
		occurrence     int
		stage          string
		privatePresent bool
	}{
		{"before private clear", 3, "clear private key", true},
		{"before generation public clear", 4, "clear generation public object", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const (
				id            = "fusion-generated-key-reset"
				slot          = piv.SlotSignature
				algorithm     = piv.AlgECCP256
				generationTag = 0xff900c
				mirrorTag     = 0xfff30a
			)
			repo := store.NewMemory()
			dev, kit := createTestCard(t, repo, "fusion-public@1", id)
			client, rt, _ := selectTestCard(t, dev)
			adapter := rt.Adapter.(*safenet.Adapter)
			adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(rt.Session)
			key, err := adapter.GenerateKey(rt.Session, slot, algorithm, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := adapter.PutCertificate(rt.Session, slot, fusionTestCertificate(t, key)); err != nil {
				t.Fatal(err)
			}
			signAfterPIN := func(client *piv.Client) error {
				t.Helper()
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatalf("verify PIN: %v", err)
				}
				return checkFusionSignature(client, algorithm, slot, key)
			}
			if err := signAfterPIN(client); err != nil {
				t.Fatalf("signing before reset: %v", err)
			}

			// The SDK clears the certificate and mirror before writing 7F48 and 7F49.
			fault := sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultRejectBefore, Occurrence: tc.occurrence}
			if err := dev.InjectFault(fault); err != nil {
				t.Fatal(err)
			}
			_, err = adapter.ResetSlotWithResult(rt.Session, slot)
			var partial *adapters.SlotMutationError
			if !errors.As(err, &partial) || partial.Stage != tc.stage {
				t.Fatalf("interrupted reset at %q: %v", tc.stage, err)
			}
			saved := readSavedFusion(t, dev, repo, id)
			generation := saved.Current.FusionGeneration[generationTag]
			hasKey := len(generation.PrivateKeyPKCS8) != 0
			if generation.Algorithm != algorithm || !generation.PublicPresent || generation.PrivatePresent != tc.privatePresent || hasKey != tc.privatePresent {
				t.Fatalf("saved generation after interruption: algorithm %02X, public %t, private %t, key material %t",
					generation.Algorithm, generation.PublicPresent, generation.PrivatePresent, hasKey)
			}

			dev = reopenTestCard(t, repo, id)
			client, rt, _ = selectTestCard(t, dev)
			adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(rt.Session)
			assertFusionObjectPair(t, client, piv.ObjectCertDigitalSig, mirrorTag, false)
			err = signAfterPIN(client)
			if tc.privatePresent && err != nil {
				t.Fatalf("signing with the retained key: %v", err)
			}
			if !tc.privatePresent && !iso7816.IsStatus(err, 0x6a86) {
				t.Fatalf("signing after the private clear: %v", err)
			}
			result, err := rt.Adapter.(*safenet.Adapter).ResetSlotWithResult(rt.Session, slot)
			if err != nil || result.Outcome != adapters.KeyDeletionPhysical {
				t.Fatalf("resumed slot reset: %+v, %v", result, err)
			}
			saved = readSavedFusion(t, dev, repo, id)
			if _, present := saved.Current.FusionGeneration[generationTag]; present {
				t.Fatal("resumed slot reset left a generation object")
			}
			dev = reopenTestCard(t, repo, id)
			client, _, _ = selectTestCard(t, dev)
			if err := signAfterPIN(client); !iso7816.IsStatus(err, 0x6a86) {
				t.Fatalf("signing after the resumed reset: %v", err)
			}
		})
	}
}

func checkFusionSignature(client *piv.Client, algorithm byte, slot piv.Slot, key crypto.PublicKey) error {
	digest := sha256.Sum256([]byte("Fusion simulator signing regression"))
	switch public := key.(type) {
	case *ecdsa.PublicKey:
		signature, err := client.SignECDSA(algorithm, slot, public, digest[:])
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(public, digest[:], signature) {
			return errors.New("invalid Fusion ECDSA signature")
		}
		return nil
	case *rsa.PublicKey:
		signature, err := client.SignRSA(algorithm, slot, public, digest[:], piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256})
		if err != nil {
			return err
		}
		if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature); err != nil {
			return err
		}
		options := piv.RSAPSSOptions{Hash: crypto.SHA256, MGF1Hash: crypto.SHA256, SaltLength: sha256.Size}
		signature, err = client.SignRSA(algorithm, slot, public, digest[:], options)
		if err != nil {
			return err
		}
		return rsa.VerifyPSS(public, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: sha256.Size})
	default:
		return fmt.Errorf("unexpected Fusion public key type %T", key)
	}
}

func fusionTestCertificate(t *testing.T, public crypto.PublicKey) []byte {
	t.Helper()
	return fusionTestCertificateWithSerial(t, public, 1)
}

func fusionTestCertificateWithSerial(t *testing.T, public crypto.PublicKey, serial int64) []byte {
	t.Helper()
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Fusion simulator fixture"},
		NotBefore: start, NotAfter: start.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "Synthetic issuer"}}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
