package sim

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionSavedRSA1024KeySignsAfterReopen(t *testing.T) {
	const id = "fusion-saved-rsa1024"
	const slot = piv.SlotAuthentication
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	image, err := catalog.Builtin().Image("fusion-public@1")
	if err != nil {
		t.Fatal(err)
	}
	kit, err := FactoryCredentials(image)
	if err != nil {
		t.Fatal(err)
	}
	repo := store.NewMemory()
	d, err := Create(t.Context(), repo, id, image, kit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// Reproduce the saved container written by the older GENERATE handler.
	next := d.snapshot.Current
	setFusionGenerationObject(&next, profile.FusionGenerationTag(byte(slot)), profile.FusionGenerationObject{
		FusionGenerationState: profile.FusionGenerationState{PrivatePresent: true, PublicPresent: true},
		Algorithm:             piv.AlgRSA1024,
		PrivateKeyPKCS8:       der,
	})
	if _, err := d.commit(next); err != nil {
		t.Fatalf("save RSA-1024 snapshot: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(t.Context(), repo, id)
	if err != nil {
		t.Fatalf("reopen saved RSA-1024 snapshot: %v", err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	})
	conn, err := reopened.Connect()
	if err != nil {
		t.Fatal(err)
	}
	client := piv.NewClient(conn)
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("saved Fusion RSA-1024 key regression"))
	signature, err := client.SignRSA(piv.AlgRSA1024, slot, &key.PublicKey, digest[:], piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatalf("sign with reopened RSA-1024 key: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("verify signature from reopened RSA-1024 key: %v", err)
	}
}
