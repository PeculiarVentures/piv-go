//go:build hardware

package integration_test

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

// TestYubiKeyDeletionByReplacement qualifies one explicitly selected disposable
// user slot. It checks the card identity on every connection and stops at any
// error, including the first PIN or management authentication failure.
func TestYubiKeyDeletionByReplacement(t *testing.T) {
	if os.Getenv("PIV_TEST_ALLOW_REPLACEMENT_DELETION") != "1" {
		t.Skip("set PIV_TEST_ALLOW_REPLACEMENT_DELETION=1 for a disposable YubiKey slot")
	}
	reader, serial := os.Getenv("PIV_TEST_READER"), os.Getenv("PIV_TEST_SERIAL")
	model, firmware := os.Getenv("PIV_TEST_MODEL"), os.Getenv("PIV_TEST_DEVICE_FIRMWARE")
	if reader == "" || serial == "" || model == "" || firmware == "" {
		t.Fatal("exact reader, serial, model and firmware are required")
	}
	number, err := strconv.ParseUint(os.Getenv("PIV_TEST_SLOT"), 16, 8)
	if err != nil {
		t.Fatal("PIV_TEST_SLOT must explicitly select a disposable user key slot")
	}
	slot := piv.Slot(number)
	if _, err := piv.ObjectIDForSlot(slot); err != nil {
		t.Fatal(err)
	}
	mode := os.Getenv("PIV_TEST_REPLACEMENT_EVIDENCE")
	if mode != "metadata" && mode != "acknowledged" {
		t.Fatal("PIV_TEST_REPLACEMENT_EVIDENCE must be metadata or acknowledged")
	}
	key, err := hex.DecodeString(os.Getenv("PIV_TEST_MANAGEMENT_KEY"))
	alg, algErr := strconv.ParseUint(os.Getenv("PIV_TEST_MANAGEMENT_ALGORITHM"), 16, 8)
	lengths := map[byte]int{piv.Alg3DES: 24, piv.AlgAES128: 16, piv.AlgAES192: 24, piv.AlgAES256: 32}
	length, supported := lengths[byte(alg)]
	if err != nil || algErr != nil || !supported || len(key) != length {
		t.Fatal("provide the hexadecimal management key and its algorithm")
	}
	defer clear(key)
	pin := os.Getenv("PIV_TEST_PIN")
	if len(pin) == 0 || len(pin) > 8 {
		t.Fatal("provide the disposable card's PIN")
	}
	a := yubikey.NewAdapter()
	t.Logf("model=%s firmware=%s slot=%s evidence=%s", model, firmware, slot, mode)
	withSession := func(operation func(*adapters.Session)) {
		t.Helper()
		inventoryYubiKey(t, "--reader", reader, serial, model, firmware)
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
		s := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(reader),
			adapters.WithManagementCredentials(byte(alg), key))
		if err := withVerifiedLifecycleSession(s, a, serial, operation); err != nil {
			t.Fatal(err)
		}
	}
	sign := func(s *adapters.Session, public *ecdsa.PublicKey) bool {
		t.Helper()
		var digest [32]byte
		if _, err := rand.Read(digest[:]); err != nil {
			t.Fatal(err)
		}
		if err := s.Client.VerifyPIN(pin); err != nil {
			t.Fatalf("verify test PIN: %v", err)
		}
		signature, err := s.Client.SignECDSA(piv.AlgECCP256, slot, public, digest[:])
		if err != nil {
			t.Fatalf("sign test challenge: %v", err)
		}
		return ecdsa.VerifyASN1(public, digest[:], signature)
	}
	var original *ecdsa.PublicKey
	withSession(func(s *adapters.Session) {
		version, err := a.PIVVersion(s)
		if err != nil {
			t.Fatalf("read PIV applet version: %v", err)
		}
		var major, minor int
		if _, err := fmt.Sscanf(version, "%d.%d.", &major, &minor); err != nil ||
			major != 1 && major != 3 && major != 4 && (major != 5 || minor >= 7) {
			t.Fatalf("test requires a known legacy PIV applet, got %s", version)
		}
		if piv.IsRetiredSlot(slot) && (major == 1 || major == 3) {
			t.Fatal("retired slots are unavailable on YubiKey NEO")
		}
		native, err := a.SupportsDeleteKey(s)
		if err != nil || native {
			t.Fatalf("test guard requires a card in the legacy firmware range: %t, %v", native, err)
		}
		if err := s.Client.VerifyPIN(pin); err != nil {
			t.Fatalf("verify test PIN before initial generation: %v", err)
		}
		generated, err := a.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		original, ok = generated.(*ecdsa.PublicKey)
		if !ok {
			t.Fatalf("expected the original P-256 public key, got %T", generated)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(39)}
		issuer, err := ecdsa.GenerateKey(original.Curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, original, issuer)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.PutCertificate(s, slot, der); err != nil {
			t.Fatal(err)
		}
	})
	plan := func(s *adapters.Session) (adapters.KeyDeletionPlan, error) {
		return a.PlanKeyDeletionWithOptions(s, slot, adapters.KeyDeletionOptions{AllowReplacement: true})
	}
	withSession(func(s *adapters.Session) {
		if !sign(s, original) {
			t.Fatal("the original key failed to verify before deletion")
		}
		p, err := plan(s)
		if err != nil || p.Strategy != adapters.KeyDeletionNativeOrReplacement {
			t.Fatalf("replacement plan: %+v, %v", p, err)
		}
		result, err := a.ApplyPlannedKeyDeletion(s, slot, p)
		want := "logical-deletion"
		if mode == "acknowledged" {
			want = "key-replaced"
		}
		if err != nil || string(result.Outcome) != want || result.PrivateKeyState != adapters.SlotStatePresent || !result.Changed() {
			t.Fatalf("replacement result: %+v, %v, want %s with a present key", result, err, want)
		}
	})
	withSession(func(s *adapters.Session) {
		if sign(s, original) {
			t.Fatal("the original key still verified after replacement and reconnect")
		}
		if _, err := a.ReadCertificate(s, slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) &&
			!iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) && !errors.Is(err, piv.ErrPublicKeyNotFound) {
			t.Fatalf("expected the original certificate to be absent: %v", err)
		}
		if mode == "acknowledged" {
			p, err := plan(s)
			if err != nil || p.Strategy != adapters.KeyDeletionNativeOrReplacement || p.Replacement == nil || p.Replacement.IdentityObservable {
				t.Fatalf("fresh plan after unobservable replacement: %+v, %v", p, err)
			}
			result, err := a.ApplyPlannedKeyDeletion(s, slot, p)
			if err != nil || result.Outcome != adapters.KeyDeletionReplaced || !result.Changed() {
				t.Fatalf("repeat replacement: %+v, %v", result, err)
			}
			return
		}
		if _, err := a.ReadPublicKey(s, slot); !errors.Is(err, piv.ErrPublicKeyNotFound) {
			t.Fatalf("replacement key must not be published as a managed public key: %v", err)
		}
		p, err := plan(s)
		if err != nil || p.Needed() {
			t.Fatalf("retained placeholder should need no writes: %+v, %v", p, err)
		}
		result, err := a.ApplyPlannedKeyDeletion(s, slot, p)
		if err != nil || result.Changed() || string(result.Outcome) != "already-logically-deleted" {
			t.Fatalf("repeat replacement: %+v, %v", result, err)
		}
	})
	if mode == "metadata" {
		// An external tool can overwrite the slot without clearing the
		// piv-go marker. Native evidence must expose that subsequent key.
		var next *ecdsa.PublicKey
		withSession(func(s *adapters.Session) {
			if err := s.AuthenticateManagementKey(a); err != nil {
				t.Fatal(err)
			}
			key, err := s.Client.GenerateKeyPair(slot, piv.AlgECCP256)
			if err != nil {
				t.Fatal(err)
			}
			var ok bool
			next, ok = key.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("expected the externally generated P-256 public key, got %T", key)
			}
		})
		withSession(func(s *adapters.Session) {
			got, err := a.ReadPublicKey(s, slot)
			if err != nil || !piv.PublicKeysEqual(got, next) || !sign(s, next) {
				t.Fatalf("external replacement was not recovered: %v", err)
			}
		})
	}
}
