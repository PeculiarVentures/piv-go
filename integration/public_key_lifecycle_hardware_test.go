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
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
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
	mismatchDER, err := x509.CreateCertificate(rand.Reader, template, template, &issuer.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	withSession(func(s *adapters.Session) {
		if err := adapter.PutCertificate(s, slot, mismatchDER); !errors.Is(err, piv.ErrPublicKeyConflict) {
			t.Fatalf("import certificate with a different P-256 key: %v", err)
		}
	})
	check("install certificate", generated)
	checkInstalledCertificate := func(want []byte) {
		t.Helper()
		if err := executeLifecycleVerifier(tool, readArgs); err != nil {
			t.Fatalf("independent certificate read: %v", err)
		}
		encoded, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(encoded)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.Equal(block.Bytes, want) {
			t.Fatal("independent tool returned a different certificate")
		}
	}
	checkInstalledCertificate(der)
	if fusion {
		renewal := *template
		renewal.SerialNumber = big.NewInt(31)
		renewed, err := x509.CreateCertificate(rand.Reader, &renewal, &renewal, generated, issuer)
		if err != nil {
			t.Fatal(err)
		}
		withSession(func(s *adapters.Session) {
			if err := adapter.PutCertificate(s, slot, renewed); err != nil {
				t.Fatalf("replace SafeNet certificate with the same public key: %v", err)
			}
		})
		checkInstalledCertificate(renewed)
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
	if fusionAdapter, ok := adapter.(*safenet.Adapter); ok {
		template.SerialNumber = big.NewInt(30)
		recoveryDER, err := x509.CreateCertificate(rand.Reader, template, template, generated, issuer)
		if err != nil {
			t.Fatal(err)
		}
		checkSafeNetCertificateOnlyRecovery(t, fusionAdapter, withSession, slot, generated, recoveryDER)
		check("SafeNet certificate-only recovery", generated)
		t.Log("SafeNet certificate-only recovery verified after reconnect")
	}
}

func checkSafeNetCertificateOnlyRecovery(t *testing.T, adapter *safenet.Adapter, withSession func(func(*adapters.Session)), slot piv.Slot, key crypto.PublicKey, der []byte) {
	t.Helper()
	mirrorTag := map[piv.Slot]uint{
		piv.SlotAuthentication: 0xFFF305,
		piv.SlotSignature:      0xFFF30A,
		piv.SlotKeyManagement:  0xFFF30B,
		piv.SlotCardAuth:       0xFFF301,
	}[slot]
	if mirrorTag == 0 {
		t.Fatalf("no SafeNet mirror for slot %s", slot)
	}
	standardTag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		t.Fatal(err)
	}
	var sharedCertificate bool
	withSession(func(s *adapters.Session) {
		if err := adapter.PutCertificate(s, slot, der); err != nil {
			t.Fatalf("install certificate for recovery check: %v", err)
		}
		stored, err := s.Client.GetData(mirrorTag)
		if err != nil {
			t.Fatalf("read SafeNet slot mirror: %v", err)
		}
		standard, err := s.Client.GetData(standardTag)
		if err != nil {
			t.Fatalf("read standard certificate object: %v", err)
		}
		mirrorDER, err := piv.ParseCertificateObjectDER(stored)
		if err == nil && bytes.Equal(mirrorDER, der) && bytes.Equal(standard, stored) {
			sharedCertificate = true
			return
		}
		got, recovered, err := piv.ParsePublicKeyObjectWithProvenance(stored)
		if err != nil || recovered || !piv.PublicKeysEqual(got, key) {
			t.Fatalf("refusing to clear a mirror that does not hold the generated key: %v", err)
		}
		if err := s.AuthenticateManagementKey(adapter); err != nil {
			t.Fatalf("authenticate before clearing the generated test mirror: %v", err)
		}
		if err := s.Client.PutData(mirrorTag, iso7816.EncodeTLV(0x53, nil)); err != nil {
			t.Fatalf("clear generated test mirror: %v", err)
		}
	})
	withSession(func(s *adapters.Session) {
		d, err := adapter.DescribeSlot(s, slot)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.ValidateCertificateMutation(slot); err != nil {
			t.Fatal(err)
		}
		if d.PublicKeySource != adapters.PublicKeySourceCertificate || d.CertSource != adapters.CertificateSourceStandard ||
			d.PublicKeyRecovered || !bytes.Equal(d.CertDER, der) || !piv.PublicKeysEqual(d.PublicKey, key) {
			t.Fatal("standard certificate is not the sole source of the expected public key")
		}
		changed, err := adapter.ApplyCertificateChange(s, slot, der)
		if sharedCertificate {
			if changed || err != nil {
				t.Fatalf("reimport shared certificate: changed=%t, err=%v", changed, err)
			}
		} else if changed || !errors.Is(err, adapters.ErrCertificateKeyUnavailable) {
			t.Fatalf("reimport with only the installed certificate as evidence: changed=%t, err=%v", changed, err)
		}
		if err := adapter.DeleteCertificate(s, slot); err != nil {
			t.Fatalf("delete certificate and recover its public key: %v", err)
		}
	})
	withSession(func(s *adapters.Session) {
		d, err := adapter.DescribeSlot(s, slot)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.ValidateCertificateMutation(slot); err != nil {
			t.Fatal(err)
		}
		if d.CertState != adapters.SlotStateAbsent || d.PublicKeySource != adapters.PublicKeySourceStoredTemplate ||
			!d.PublicKeyRecovered || !piv.PublicKeysEqual(d.PublicKey, key) {
			t.Fatal("certificate and recovered mirror state differ from expectations after reconnect")
		}
		stored, err := s.Client.GetData(mirrorTag)
		if err != nil {
			t.Fatalf("read recovered mirror %06X after reconnect: %v", mirrorTag, err)
		}
		outer, rest, err := iso7816.ParseTLV(stored)
		if err != nil || len(rest) != 0 || outer.Tag != 0x53 {
			t.Fatalf("invalid recovered mirror envelope: %v", err)
		}
		fields, err := iso7816.ParseAllTLV(outer.Value)
		if err != nil || len(fields) != 4 || fields[0].Tag != 0x7F49 || fields[1].Tag != 0x82 ||
			fields[2].Tag != 0x71 || fields[3].Tag != 0xFE {
			t.Fatalf("recovered mirror %06X does not contain 7F49, 82, 71 and FE in order: %v", mirrorTag, err)
		}
		if err := adapter.PutCertificate(s, slot, der); err != nil {
			t.Fatalf("install a matching certificate using the persisted recovered key: %v", err)
		}
	})
}
