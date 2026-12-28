package sim_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/vendors"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyP256SigningAndCertificateSurviveReopen(t *testing.T) {
	for _, backend := range []string{"memory", "filesystem"} {
		t.Run(backend, func(t *testing.T) {
			repo := consumerRepository(t, backend)
			device, kit := createTestCard(t, repo, yubiKey543Model, "signing")
			client, rt, _ := selectTestCard(t, device)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter := rt.Adapter.(*yubikey.Adapter)

			const slot = piv.SlotAuthentication
			key, err := adapter.GenerateKey(rt.Session, slot, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever)
			if err != nil {
				t.Fatal(err)
			}
			generated, ok := key.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("unexpected generated public key type %T", key)
			}
			certificate := issueSimulatorCertificate(t, generated)
			if err := adapter.PutCertificate(rt.Session, slot, certificate); err != nil {
				t.Fatal(err)
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}

			reopened := reopenTestCard(t, repo, "signing")
			client, rt, conn := selectTestCard(t, reopened)
			adapter = rt.Adapter.(*yubikey.Adapter)
			saved, err := adapter.ReadCertificate(rt.Session, slot)
			if err != nil || !bytes.Equal(saved, certificate) {
				t.Fatalf("reopened certificate differs: %v", err)
			}
			parsed, err := x509.ParseCertificate(saved)
			if err != nil {
				t.Fatal(err)
			}
			public, ok := parsed.PublicKey.(*ecdsa.PublicKey)
			if !ok || !piv.PublicKeysEqual(public, generated) {
				t.Fatal("stored certificate does not contain the generated public key")
			}
			digest := sha256.Sum256([]byte("synthetic PIV signing lifecycle"))
			if _, err := client.SignECDSA(piv.AlgECCP256, slot, public, digest[:]); !iso7816.IsStatus(err, 0x6982) {
				t.Fatalf("reopen retained PIN authorization: %v", err)
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			revision := reopened.Info().Revision
			for range 2 {
				assertP256Signature(t, client, slot, public, digest)
			}
			if reopened.Info().Revision != revision {
				t.Fatal("signing changed the persisted card state")
			}

			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := reopened.RestoreInitial(); err != nil {
				t.Fatal(err)
			}
			_, rt, _ = selectTestCard(t, reopened)
			description, err := slots.DescribeSlot(rt, slot)
			if err != nil || description.KeyState != adapters.SlotStateAbsent || description.CertState != adapters.SlotStateAbsent {
				t.Fatalf("restore did not clear the key and certificate: %+v, %v", description, err)
			}
		})
	}
}

func TestYubiKeyP256SigningPINPolicies(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), yubiKey543Model, "signing-policy")
	client, rt, conn := selectTestCard(t, device)
	adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
	adapter := rt.Adapter.(*yubikey.Adapter)
	always, err := adapter.GenerateKey(rt.Session, piv.SlotSignature, piv.AlgECCP256, piv.PinPolicyAlways, piv.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	never, err := adapter.GenerateKey(rt.Session, piv.SlotCardAuth, piv.AlgECCP256, piv.PinPolicyNever, piv.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	once, err := adapter.GenerateKey(rt.Session, piv.SlotAuthentication, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("synthetic PIV signing policy fixture"))
	assertP256Signature(t, client, piv.SlotCardAuth, never.(*ecdsa.PublicKey), digest)

	public := always.(*ecdsa.PublicKey)
	assertDenied := func() {
		t.Helper()
		if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotSignature, public, digest[:]); !iso7816.IsStatus(err, 0x6982) {
			t.Fatalf("PIN Always signing without fresh verification: %v", err)
		}
	}
	assertDenied()
	if err := client.ChangePIN(kit.PIN(), nextTestPIN); err != nil {
		t.Fatal(err)
	}
	assertDenied()
	if _, err := client.SignECDSA(piv.AlgECCP256, piv.SlotAuthentication, once.(*ecdsa.PublicKey), digest[:]); !iso7816.IsStatus(err, 0x6982) {
		t.Fatalf("CHANGE PIN authorized a PIN Once signature: %v", err)
	}
	if err := client.VerifyPIN(nextTestPIN); err != nil {
		t.Fatal(err)
	}
	assertAPDUStatus(t, conn, &iso7816.Command{Ins: 0xf7, P2: byte(piv.SlotSignature), Le: -1}, 0x9000)
	assertDenied()
	assertP256Signature(t, client, piv.SlotAuthentication, once.(*ecdsa.PublicKey), digest)
	if err := client.VerifyPIN(nextTestPIN); err != nil {
		t.Fatal(err)
	}
	assertAPDUStatus(t, conn, &iso7816.Command{Ins: 0x20, P2: 0x80, Le: -1}, 0x9000)
	assertDenied()
	assertP256Signature(t, client, piv.SlotAuthentication, once.(*ecdsa.PublicKey), digest)
	if err := client.VerifyPIN(nextTestPIN); err != nil {
		t.Fatal(err)
	}
	assertP256Signature(t, client, piv.SlotCardAuth, never.(*ecdsa.PublicKey), digest)
	assertDenied()
	if err := client.VerifyPIN(nextTestPIN); err != nil {
		t.Fatal(err)
	}
	assertP256Signature(t, client, piv.SlotSignature, public, digest)
	assertDenied()
	if err := client.VerifyPIN(nextTestPIN); err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyPIN(wrongTestPIN); !iso7816.IsStatus(err, 0x63c2) {
		t.Fatalf("wrong PIN did not consume one attempt: %v", err)
	}
	assertDenied()
	if err := client.VerifyPIN(nextTestPIN); err != nil {
		t.Fatal(err)
	}
	assertP256Signature(t, client, piv.SlotSignature, public, digest)
}

func TestYubiKeyP256SigningDigestAndTouch(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), yubiKey543Model, "signing-digest")
	client, rt, conn := selectTestCard(t, device)
	adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
	adapter := rt.Adapter.(*yubikey.Adapter)
	const slot = piv.SlotCardAuth
	key, err := adapter.GenerateKey(rt.Session, slot, piv.AlgECCP256, piv.PinPolicyNever, piv.TouchPolicyNever)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("synthetic PIV challenge with a shorter digest"))
	signature, err := client.Authenticate(piv.AlgECCP256, slot, digest[:20])
	if err != nil || !ecdsa.VerifyASN1(key.(*ecdsa.PublicKey), digest[:20], signature) {
		t.Fatalf("short digest signature did not verify: %v", err)
	}
	if _, err := client.Authenticate(piv.AlgECCP256, slot, append(digest[:], 0)); !iso7816.IsStatus(err, 0x6a80) {
		t.Fatalf("oversized P-256 digest: %v", err)
	}
	cmd := privateOperationAPDU(piv.AlgECCP256, slot, false, 0x81, digest[:])
	signature = privateOperationOutput(t, conn, cmd)
	if !ecdsa.VerifyASN1(key.(*ecdsa.PublicKey), digest[:], signature) {
		t.Fatal("signature from a request without a response placeholder did not verify")
	}
	for _, touch := range []byte{piv.TouchPolicyAlways, piv.TouchPolicyCached} {
		if _, err := adapter.GenerateKey(rt.Session, slot, piv.AlgECCP256, piv.PinPolicyNever, touch); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Authenticate(piv.AlgECCP256, slot, digest[:]); !iso7816.IsStatus(err, 0x6982) {
			t.Fatalf("signing with touch policy %d: %v", touch, err)
		}
	}
}

func TestYubiKeySigningSnapshotRejectsMismatchedKey(t *testing.T) {
	repo := store.NewMemory()
	device, kit := createTestCard(t, repo, yubiKey543Model, "invalid-key")
	_, rt, _ := selectTestCard(t, device)
	adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
	adapter := rt.Adapter.(*yubikey.Adapter)
	const slot = piv.SlotAuthentication
	if _, err := adapter.GenerateKey(rt.Session, slot, piv.AlgECCP256, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	lease, err := repo.Open(t.Context(), "invalid-key")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	revision, data, err := lease.Load()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _, _, err := state.Decode(data, vendors.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	savedSlot := snapshot.Current.Slots[byte(slot)]
	if len(savedSlot.PrivateKeyPKCS8) == 0 {
		t.Fatal("snapshot does not contain generated test key material")
	}
	unrelated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	savedSlot.PrivateKeyPKCS8, err = x509.MarshalPKCS8PrivateKey(unrelated)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Current.Slots[byte(slot)] = savedSlot
	data, err = snapshot.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := lease.Commit(revision, data); err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	opened, err := sim.Open(t.Context(), repo, "invalid-key")
	if opened != nil {
		defer opened.Close()
	}
	if !errors.Is(err, store.ErrCorrupt) || !strings.Contains(err.Error(), "current state") {
		t.Fatalf("open with mismatched key and public metadata: %v", err)
	}
}

func assertP256Signature(t *testing.T, client *piv.Client, slot piv.Slot, key *ecdsa.PublicKey, digest [sha256.Size]byte) {
	t.Helper()
	signature, err := client.SignECDSA(piv.AlgECCP256, slot, key, digest[:])
	if err != nil {
		t.Fatalf("PIV signing: %v", err)
	}
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		t.Fatal("signature did not verify against the corresponding public key")
	}
}

func issueSimulatorCertificate(t *testing.T, key crypto.PublicKey) []byte {
	t.Helper()
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Synthetic emulator test issuer"},
		PublicKey: issuerKey.Public(),
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Synthetic PIV signing certificate"},
		NotBefore:    time.Unix(1700000000, 0),
		NotAfter:     time.Unix(1900000000, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, key, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
