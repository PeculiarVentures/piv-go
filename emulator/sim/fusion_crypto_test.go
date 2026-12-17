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
		{"RSA-1024", piv.AlgRSA1024, piv.SlotAuthentication, 0xfff305},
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
			if tc.algorithm == piv.AlgECCP256 {
				if err := rt.Session.AuthenticateManagementKey(adapter); err != nil {
					t.Fatal(err)
				}
				if _, err := client.GenerateKeyPair(tc.slot, tc.algorithm); !iso7816.IsStatus(err, 0x6985) {
					t.Fatalf("P-256 generation without prepared parameters: %v", err)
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
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fusion simulator fixture"},
		NotBefore: start, NotAfter: start.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "Synthetic issuer"}}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
