//go:build hardware

package integration_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

// TestPublicKeyLifecycle replaces keys/certificates in ONE explicitly selected
// disposable slot. It never resets a card. Reconnects use new PC/SC connections,
// and an independent PIV tool reads the installed standard certificate object.
func TestPublicKeyLifecycle(t *testing.T) {
	if os.Getenv("PIV_TEST_ALLOW_KEY_REPLACEMENT") != "1" {
		t.Skip("set PIV_TEST_ALLOW_KEY_REPLACEMENT=1 for a disposable card slot")
	}
	reader, serial := os.Getenv("PIV_TEST_READER"), os.Getenv("PIV_TEST_SERIAL")
	model, firmware := os.Getenv("PIV_TEST_MODEL"), os.Getenv("PIV_TEST_DEVICE_FIRMWARE")
	if reader == "" || serial == "" || model == "" || firmware == "" {
		t.Fatal("exact reader, serial, model and firmware are required")
	}
	slotValue, err := strconv.ParseUint(os.Getenv("PIV_TEST_SLOT"), 16, 8)
	if err != nil {
		t.Fatal("PIV_TEST_SLOT must explicitly select 9a, 9c, 9d or 9e")
	}
	slot := piv.Slot(slotValue)
	key, err := hex.DecodeString(os.Getenv("PIV_TEST_MANAGEMENT_KEY"))
	if err != nil || len(key) == 0 {
		t.Fatal("PIV_TEST_MANAGEMENT_KEY must be hexadecimal")
	}
	pin := os.Getenv("PIV_TEST_PIN")
	if len(pin) == 0 || len(pin) > 8 {
		t.Fatal("PIV_TEST_PIN must contain the disposable card's PIV PIN (up to 8 bytes)")
	}
	algorithm, err := strconv.ParseUint(os.Getenv("PIV_TEST_MANAGEMENT_ALGORITHM"), 16, 8)
	if err != nil {
		t.Fatal("explicit management algorithm is required")
	}
	var adapter interface {
		adapters.Adapter
		adapters.CertificateAdapter
		adapters.KeyGenerationPolicyAdapter
		adapters.SlotInspector
	}
	fusion := os.Getenv("PIV_TEST_ADAPTER") == "safenet"
	if fusion {
		adapter = safenet.NewAdapter()
	} else if os.Getenv("PIV_TEST_ADAPTER") == "yubikey" {
		adapter = yubikey.NewAdapter()
	} else {
		t.Fatal("PIV_TEST_ADAPTER must be yubikey or safenet")
	}
	certPath := filepath.Join(t.TempDir(), "certificate.pem")
	tool := os.Getenv("PIV_TEST_PIV_TOOL")
	if fusion {
		tool = os.Getenv("PIV_TEST_SAFENET_VERIFIER")
	}
	tool, readArgs, err := preflightLifecycleVerifier(fusion, tool, reader, slot, certPath, executeLifecycleVerifier)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("adapter=%s model=%s declared firmware=%s reader=%s slot=%s verifier=%s", adapter.Name(), model, firmware, reader, slot, tool)
	withSession := func(operation func(*adapters.Session)) {
		if !fusion {
			inventoryYubiKey(t, "--reader", reader, serial, model, firmware)
		}
		ctx, err := pcsc.NewContext()
		if err != nil {
			t.Fatal(err)
		}
		defer ctx.Release()
		card, err := ctx.Connect(reader)
		if err != nil {
			t.Fatal(err)
		}
		defer card.Close()
		session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(reader), adapters.WithManagementCredentials(byte(algorithm), key))
		if err := withVerifiedLifecycleSession(session, adapter, serial, operation); err != nil {
			t.Fatal(err)
		}
	}
	var generated crypto.PublicKey
	withSession(func(s *adapters.Session) {
		if err := s.Client.VerifyPIN(pin); err != nil {
			t.Fatalf("verify PIV PIN before replacing the key: %v", err)
		}
		var err error
		generated, err = adapter.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
	})
	check := func(stage string, want crypto.PublicKey) {
		t.Helper()
		withSession(func(s *adapters.Session) {
			got, err := adapter.ReadPublicKey(s, slot)
			if err != nil || !piv.PublicKeysEqual(got, want) {
				t.Fatalf("%s: public key after reconnect does not match: %v", stage, err)
			}
			publicKey, ok := got.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("%s: expected an ECDSA public key, got %T", stage, got)
			}
			var challenge [32]byte
			if _, err := rand.Read(challenge[:]); err != nil {
				t.Fatalf("%s: generate signing challenge: %v", stage, err)
			}
			digest := sha256.Sum256(challenge[:])
			if err := s.Client.VerifyPIN(pin); err != nil {
				t.Fatalf("%s: verify PIV PIN: %v", stage, err)
			}
			signature, err := s.Client.SignECDSA(piv.AlgECCP256, slot, publicKey, digest[:])
			if err != nil {
				t.Fatalf("%s: sign challenge on the card: %v", stage, err)
			}
			if !ecdsa.VerifyASN1(publicKey, digest[:], signature) {
				t.Fatalf("%s: card signature does not match the recovered public key", stage)
			}
		})
	}
	check("generate", generated)
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(29), Subject: pkix.Name{CommonName: "piv-go lifecycle qualification"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, generated, issuer)
	if err != nil {
		t.Fatal(err)
	}
	withSession(func(s *adapters.Session) {
		if err := adapter.PutCertificate(s, slot, der); err != nil {
			t.Fatal(err)
		}
	})
	check("install certificate", generated)
	if err := executeLifecycleVerifier(tool, readArgs); err != nil {
		t.Fatalf("independent certificate read: %v", err)
	}
	encoded, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, der) {
		t.Fatal("independent tool returned a different certificate")
	}
	checkCertificateAbsent := func() {
		withSession(func(s *adapters.Session) {
			description, err := adapter.DescribeSlot(s, slot)
			if err != nil {
				t.Fatal(err)
			}
			if err := description.ValidateCertificateMutation(slot); err != nil {
				t.Fatal(err)
			}
			if description.CertState != adapters.SlotStateAbsent {
				t.Fatal("old certificate survived the operation")
			}
		})
	}
	withSession(func(s *adapters.Session) {
		if err := adapter.DeleteCertificate(s, slot); err != nil {
			t.Fatal(err)
		}
	})
	check("delete certificate", generated)
	checkCertificateAbsent()
	withSession(func(s *adapters.Session) {
		if err := adapter.PutCertificate(s, slot, der); err != nil {
			t.Fatal(err)
		}
		next, err := adapter.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if piv.PublicKeysEqual(next, generated) {
			t.Fatal("replacement reused old public data")
		}
		generated = next
	})
	check("replace key", generated)
	checkCertificateAbsent()
	if importer, ok := adapter.(adapters.KeyImportAdapter); ok {
		withSession(func(s *adapters.Session) {
			if err := importer.ImportKey(s, slot, piv.AlgECCP256, issuer, 0, 0); err != nil {
				t.Fatal(err)
			}
		})
		check("import key", &issuer.PublicKey)
	} else {
		t.Log("private key import is unsupported by this adapter")
	}
}
