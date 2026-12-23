package sim_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	yubiKey543SigningImage = "yubikey5c-nfc-5-4-3-crypto@2"
	yubiKey573SigningImage = "yubikey5c-nfc-5-7-3-crypto@1"
)

func TestYubiKey5SigningAlgorithms(t *testing.T) {
	for _, profile := range []struct {
		image      string
		algorithms []byte
	}{
		{yubiKey543SigningImage, []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384}},
		{yubiKey573SigningImage, []byte{
			piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384, piv.AlgRSA3072, piv.AlgRSA4096, piv.AlgEd25519,
		}},
	} {
		t.Run(profile.image, func(t *testing.T) {
			repo := consumerRepository(t, "filesystem")
			device, kit := createTestCard(t, repo, profile.image, "signing-matrix")
			_, runtime, _ := selectTestCard(t, device)
			adapters.WithManagementCredentials(0, kit.MGM())(runtime.Session)
			adapter := runtime.Adapter.(*yubikey.Adapter)
			certificates := make([][]byte, len(profile.algorithms))
			for i, algorithm := range profile.algorithms {
				slot := piv.Slot(0x82 + i)
				public, err := adapter.GenerateKey(runtime.Session, slot, algorithm, piv.PinPolicyAlways, piv.TouchPolicyNever)
				if err != nil {
					t.Fatalf("generate %02X: %v", algorithm, err)
				}
				if opaque, ok := public.(*piv.OpaquePublicKey); ok && opaque.Algorithm == piv.AlgEd25519 {
					public = ed25519.PublicKey(opaque.Raw)
				}
				certificates[i] = issueSimulatorCertificate(t, public)
				if err := adapter.PutCertificate(runtime.Session, slot, certificates[i]); err != nil {
					t.Fatalf("store %02X certificate: %v", algorithm, err)
				}
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := reopenTestCard(t, repo, "signing-matrix")
			client, runtime, _ := selectTestCard(t, reopened)
			revision := reopened.Info().Revision
			for i, algorithm := range profile.algorithms {
				slot := piv.Slot(0x82 + i)
				got, err := adapter.ReadCertificate(runtime.Session, slot)
				if err != nil || !bytes.Equal(got, certificates[i]) {
					t.Fatalf("reopened %02X certificate differs: %v", algorithm, err)
				}
				cert, err := x509.ParseCertificate(got)
				if err != nil {
					t.Fatal(err)
				}
				checkYubiKey5Signature(t, client, kit.PIN(), slot, algorithm, cert.PublicKey)
			}
			if reopened.Info().Revision != revision {
				t.Fatal("signing changed the persisted card revision")
			}
			if profile.image == yubiKey573SigningImage {
				const slot = piv.Slot(0x82) // The first generated RSA-1024 key.
				if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES192, kit.MGM()); err != nil {
					t.Fatal(err)
				}
				_, err := client.ExecuteChecked(&iso7816.Command{Ins: 0xf6, P1: 0xff, P2: byte(slot), Le: -1})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := client.Authenticate(piv.AlgRSA1024, slot, make([]byte, 128)); !iso7816.IsStatus(err, 0x6a88) {
					t.Fatalf("sign after native deletion: %v", err)
				}
				got, err := adapter.ReadCertificate(runtime.Session, slot)
				if err != nil || !bytes.Equal(got, certificates[0]) {
					t.Fatalf("native key deletion affected the separate certificate: %v", err)
				}
			}
		})
	}
}

func TestYubiKey543CryptoRejectsNewerAlgorithms(t *testing.T) {
	device, kit := createTestCard(t, consumerRepository(t, "memory"), yubiKey543SigningImage, "earlier-firmware")
	client, _, conn := selectTestCard(t, device)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	for _, algorithm := range []byte{piv.AlgRSA3072, piv.AlgRSA4096, piv.AlgEd25519, piv.AlgX25519} {
		cmd := &iso7816.Command{Ins: 0x47, P2: byte(piv.SlotAuthentication), Le: 256,
			Data: iso7816.EncodeTLV(0xac, iso7816.EncodeTLV(0x80, []byte{algorithm}))}
		assertAPDUStatus(t, conn, cmd, 0x6a80)
	}
}

func checkYubiKey5Signature(t *testing.T, client *piv.Client, pin string, slot piv.Slot, algorithm byte, public crypto.PublicKey) {
	t.Helper()
	message := []byte("synthetic signing matrix fixture")
	verifyPIN := func() {
		t.Helper()
		if err := client.VerifyPIN(pin); err != nil {
			t.Fatal(err)
		}
	}
	switch key := public.(type) {
	case *rsa.PublicKey:
		digest := sha256.Sum256(message)
		verifyPIN()
		sig, err := client.SignRSA(algorithm, slot, key, digest[:], piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256})
		if err != nil {
			t.Fatalf("PKCS #1 v1.5 %02X: %v", algorithm, err)
		}
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
			t.Fatalf("verify PKCS #1 v1.5 %02X: %v", algorithm, err)
		}
		options := piv.RSAPSSOptions{Hash: crypto.SHA256, MGF1Hash: crypto.SHA256, SaltLength: 20}
		if _, err := client.SignRSA(algorithm, slot, key, digest[:], options); !iso7816.IsStatus(err, 0x6982) {
			t.Fatalf("RSA %02X reused PIN Always: %v", algorithm, err)
		}
		verifyPIN()
		sig, err = client.SignRSA(algorithm, slot, key, digest[:], options)
		if err != nil {
			t.Fatalf("PSS %02X: %v", algorithm, err)
		}
		if err := rsa.VerifyPSS(key, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: options.SaltLength}); err != nil {
			t.Fatalf("verify PSS %02X: %v", algorithm, err)
		}
	case *ecdsa.PublicKey:
		digest := sha512.Sum384(message)
		verifyPIN()
		sig, err := client.SignECDSA(algorithm, slot, key, digest[:])
		if err != nil || !ecdsa.VerifyASN1(key, digest[:], sig) {
			t.Fatalf("ECDSA %02X signature did not verify: %v", algorithm, err)
		}
	case ed25519.PublicKey:
		for _, input := range [][]byte{nil, bytes.Repeat(message, 12)} {
			verifyPIN()
			sig, err := client.Authenticate(algorithm, slot, input)
			if err != nil || !ed25519.Verify(key, input, sig) {
				t.Fatalf("Ed25519 signature did not verify for %d input bytes: %v", len(input), err)
			}
		}
	default:
		t.Fatalf("unexpected public key type %T", public)
	}
}
