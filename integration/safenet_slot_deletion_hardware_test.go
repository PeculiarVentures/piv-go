//go:build hardware

package integration_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

// TestSafeNetSlotDeletion replaces and deletes keys in a disposable 9C slot.
// It checks the same hardware serial in every transaction and stops on the
// first failure, including a PIN or management authentication error.
func TestSafeNetSlotDeletion(t *testing.T) {
	if os.Getenv("PIV_TEST_ALLOW_SAFENET_SLOT_DELETION") != "1" {
		t.Skip("set PIV_TEST_ALLOW_SAFENET_SLOT_DELETION=1 for a disposable SafeNet Fusion 9C slot")
	}
	reader, serial := os.Getenv("PIV_TEST_READER"), os.Getenv("PIV_TEST_SERIAL")
	firmware := os.Getenv("PIV_TEST_DEVICE_FIRMWARE")
	serialBytes, serialErr := hex.DecodeString(serial)
	if reader == "" || firmware == "" || serialErr != nil || len(serialBytes) == 0 {
		t.Fatal("exact reader, hexadecimal SafeNet hardware serial and firmware are required")
	}
	if os.Getenv("PIV_TEST_ADAPTER") != "safenet" ||
		!strings.EqualFold(os.Getenv("PIV_TEST_SLOT"), "9c") {
		t.Fatal("select PIV_TEST_ADAPTER=safenet and PIV_TEST_SLOT=9c explicitly")
	}
	managementKey, keyErr := hex.DecodeString(os.Getenv("PIV_TEST_MANAGEMENT_KEY"))
	algorithm, algorithmErr := strconv.ParseUint(os.Getenv("PIV_TEST_MANAGEMENT_ALGORITHM"), 16, 8)
	keyLengths := map[byte]int{piv.AlgAES128: 16, piv.AlgAES192: 24, piv.AlgAES256: 32}
	keyLength, validAlgorithm := keyLengths[byte(algorithm)]
	if keyErr != nil || algorithmErr != nil || !validAlgorithm || len(managementKey) != keyLength {
		t.Fatal("provide a hexadecimal management key and the matching AES algorithm")
	}
	defer clear(managementKey)
	pin := os.Getenv("PIV_TEST_PIN")
	if len(pin) == 0 || len(pin) > 8 {
		t.Fatal("provide the disposable card's PIV PIN (up to 8 bytes)")
	}
	adapter := safenet.NewAdapter()
	const slot = piv.SlotSignature
	const mirrorTag = 0xFFF30A
	standardTag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		t.Fatal(err)
	}
	otherStandardTag, err := piv.ObjectIDForSlot(piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	otherTags := [...]uint{otherStandardTag, 0xFFF305}
	var otherBefore [len(otherTags)][]byte
	t.Logf("adapter=SafeNet Fusion declared firmware=%s reader=%s slot=%s", firmware, reader, slot)
	withSession := func(operation func(*adapters.Session)) {
		t.Helper()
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
		session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(reader),
			adapters.WithManagementCredentials(byte(algorithm), managementKey))
		if err := withVerifiedLifecycleSession(session, adapter, serial, operation); err != nil {
			t.Fatal(err)
		}
	}
	withSession(func(s *adapters.Session) {
		for i, tag := range otherTags {
			otherBefore[i] = safeNetDeletionReadObject(t, s.Client, tag)
		}
	})
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		name string
		run  func(*adapters.Session, piv.Slot) error
	}{
		{"key delete", adapter.DeleteKey},
		{"slot reset", adapter.ResetSlot},
	} {
		var original *ecdsa.PublicKey
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(challenge[:])
		withSession(func(s *adapters.Session) {
			if err := s.Client.VerifyPIN(pin); err != nil {
				t.Fatalf("verify PIN before generating a disposable key: %v", err)
			}
			key, err := adapter.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
			if err != nil {
				t.Fatalf("generate disposable key: %v", err)
			}
			var ok bool
			original, ok = key.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("expected a P-256 key, got %T", key)
			}
			now := time.Now()
			template := &x509.Certificate{
				SerialNumber: big.NewInt(31),
				Subject:      pkix.Name{CommonName: "piv-go SafeNet slot deletion test"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(time.Hour),
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, original, issuer)
			if err != nil {
				t.Fatal(err)
			}
			if err := adapter.PutCertificate(s, slot, der); err != nil {
				t.Fatalf("install matching certificate: %v", err)
			}
		})
		withSession(func(s *adapters.Session) {
			if err := s.Client.VerifyPIN(pin); err != nil {
				t.Fatalf("verify PIN before checking the original key: %v", err)
			}
			signature, err := s.Client.SignECDSA(piv.AlgECCP256, slot, original, digest[:])
			if err != nil || !ecdsa.VerifyASN1(original, digest[:], signature) {
				t.Fatalf("original key did not produce a matching signature: %v", err)
			}
			if len(safeNetDeletionReadObject(t, s.Client, standardTag)) == 0 ||
				len(safeNetDeletionReadObject(t, s.Client, mirrorTag)) == 0 {
				t.Fatal("expected a populated standard certificate and mirror before deletion")
			}
			if err := operation.run(s, slot); err != nil {
				t.Fatalf("%s: %v", operation.name, err)
			}
		})
		if _, err := rand.Read(challenge[:]); err != nil {
			t.Fatal(err)
		}
		digest = sha256.Sum256(challenge[:])
		withSession(func(s *adapters.Session) {
			if err := s.Client.VerifyPIN(pin); err != nil {
				t.Fatalf("verify PIN before checking that signing fails: %v", err)
			}
			_, err := s.Client.SignECDSA(piv.AlgECCP256, slot, original, digest[:])
			status, present := iso7816.StatusWordFromError(err)
			if !present || (status != iso7816.SwFileNotFound && status != iso7816.SwReferencedDataNotFound) {
				t.Fatalf("%s: expected a confirmed missing-key status for signing after reconnect: %v", operation.name, err)
			}
			for _, tag := range []uint{standardTag, mirrorTag} {
				if len(safeNetDeletionReadObject(t, s.Client, tag)) != 0 {
					t.Fatalf("%s: object %06X survived deletion", operation.name, tag)
				}
			}
			result, err := adapter.DeleteKeyWithResult(s, slot)
			if err != nil || result.Strategy != adapters.KeyDeletionVendorReset ||
				result.Outcome != adapters.KeyDeletionPhysical {
				t.Fatalf("%s: repeat vendor reset: result=%+v, err=%v", operation.name, result, err)
			}
			t.Logf("%s: original key absent (signing status %04X), public objects cleared, repeat acknowledged", operation.name, status)
		})
		withSession(func(s *adapters.Session) {
			for _, tag := range []uint{standardTag, mirrorTag} {
				if len(safeNetDeletionReadObject(t, s.Client, tag)) != 0 {
					t.Fatalf("%s: object %06X reappeared after the repeat", operation.name, tag)
				}
			}
			for i, tag := range otherTags {
				if !bytes.Equal(safeNetDeletionReadObject(t, s.Client, tag), otherBefore[i]) {
					t.Fatalf("%s: unrelated 9A object %06X changed", operation.name, tag)
				}
			}
		})
	}
}

func safeNetDeletionReadObject(t *testing.T, client *piv.Client, tag uint) []byte {
	t.Helper()
	data, err := client.GetData(tag)
	if iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) {
		return nil
	}
	// Fusion also reports 6A80 for a missing object at these four tags.
	switch tag {
	case piv.ObjectCertPIVAuth, piv.ObjectCertDigitalSig, 0xFFF305, 0xFFF30A:
		if iso7816.IsStatus(err, iso7816.SwWrongData) {
			return nil
		}
	}
	if err != nil {
		t.Fatalf("read object %06X: %v", tag, err)
	}
	if bytes.Equal(data, []byte{0x53, 0x00}) {
		return nil
	}
	return data
}
