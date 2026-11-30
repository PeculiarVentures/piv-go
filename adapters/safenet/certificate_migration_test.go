package safenet

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestPutCertificatePreservesOnlyCertificateDuringMirrorMigration(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(serial int64) []byte {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(serial)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	old, replacement := certificate(1), certificate(2)
	for _, tc := range []struct {
		name        string
		fail        uint
		partial     bool
		writes      []uint
		certificate []byte
	}{
		{"standard rejected", standard, false, []uint{standard}, old},
		{"mirror rejected", mirror, true, []uint{standard, mirror}, replacement},
		{"migration complete", 0, false, []uint{standard, mirror}, replacement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			object := buildCertificateObject(old)
			state := map[uint][]byte{mirror: object}
			fail := tc.fail
			card, session, writes := safeNetCertificateMutationCard(t, state, &fail)
			adapter := NewAdapter()
			err := adapter.PutCertificate(session(), slot, replacement)
			if tc.fail == 0 && err != nil || tc.fail != 0 && !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("write error = %v", err)
			}
			var partial *adapters.SlotMutationError
			if errors.As(err, &partial) != tc.partial || partial != nil && (partial.Stage != "preserve mirror public key" || partial.PrivateKeyMayHaveChanged) {
				t.Fatalf("unexpected partial result: %v", err)
			}
			if !slices.Equal(*writes, tc.writes) {
				t.Fatalf("writes = %X, want %X", *writes, tc.writes)
			}
			got, err := adapter.ReadCertificate(session(), slot)
			if err != nil || !bytes.Equal(got, tc.certificate) {
				t.Fatalf("certificate unavailable or incorrect after migration: %v", err)
			}
			if tc.fail != 0 && !bytes.Equal(state[mirror], object) {
				t.Fatal("failed migration changed the previous mirror certificate")
			}
			if tc.fail == 0 {
				requireSafeNetMirrorKey(t, state[mirror], &key.PublicKey)
			}
			if tc.fail != mirror {
				return
			}

			// The replacement DER already matches the standard object, but
			// the failed mirror write left the original certificate there.
			fail, *writes, card.TransmittedCommands = 0, nil, nil
			needed, err := adapter.CertificateChangeNeeded(session(), slot, replacement)
			if err != nil || !needed {
				t.Fatalf("preview missed an old mirror certificate: needed=%t err=%v", needed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
			enqueueManagementAuthenticate(card)
			changed, err := adapter.ApplyCertificateChange(session(), slot, replacement)
			if err != nil || !changed || !slices.Equal(*writes, []uint{mirror}) {
				t.Fatalf("retry: changed=%t writes=%X error=%v", changed, *writes, err)
			}
			requireSafeNetMirrorKey(t, state[mirror], &key.PublicKey)
			card.TransmittedCommands = nil
			needed, err = adapter.CertificateChangeNeeded(session(), slot, replacement)
			if err != nil || needed {
				t.Fatalf("canonical preview = %t, %v", needed, err)
			}
			changed, err = adapter.ApplyCertificateChange(session(), slot, replacement)
			if err != nil || changed {
				t.Fatalf("canonical apply = %t, %v", changed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}

func safeNetCertificateMutationCard(t *testing.T, state map[uint][]byte, fail *uint) (*emulator.Card, func() *adapters.Session, *[]uint) {
	t.Helper()
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	enqueueManagementAuthenticate(card)
	card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		tag, err := dataTagFromGetDataCommand(raw)
		if err != nil {
			return nil, err
		}
		if value, ok := state[tag]; ok {
			return emulator.BuildSuccessResponse(value), nil
		}
		return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
	})
	var writes []uint
	var tag uint
	var value []byte
	card.RegisterINSHandler(0xDB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		command, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		data := command.Data
		if tag == 0 {
			objectID, payload, err := iso7816.ParseTLV(data)
			if err != nil {
				return nil, err
			}
			for _, b := range objectID.Value {
				tag = tag<<8 | uint(b)
			}
			writes = append(writes, tag)
			if tag == *fail {
				tag, value = 0, nil
				return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil
			}
			data = payload
		}
		value = append(value, data...)
		if command.Cla&0x10 == 0 {
			state[tag] = value
			tag, value = 0, nil
		}
		return emulator.BuildSuccessResponse(nil), nil
	})
	session := func() *adapters.Session {
		return adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	}
	return card, session, &writes
}

func requireNoSafeNetCertificateWrite(t *testing.T, card *emulator.Card) {
	t.Helper()
	for _, command := range card.TransmittedCommands {
		if command[1] == 0xDB || command[1] == 0x87 {
			t.Fatalf("unexpected write or management authentication: %X", command)
		}
	}
}

func requireSafeNetMirrorKey(t *testing.T, object []byte, want *ecdsa.PublicKey) {
	t.Helper()
	fields, err := iso7816.ParseAllTLV(object)
	if err != nil || len(fields) != 1 || fields[0].Tag != 0x53 {
		t.Fatalf("expected a wrapped mirror object: %X, err=%v", object, err)
	}
	fields, err = iso7816.ParseAllTLV(fields[0].Value)
	if err != nil || len(fields) != 3 || fields[0].Tag != 0x7F49 || fields[1].Tag != 0x71 || fields[2].Tag != 0xFE {
		t.Fatalf("expected a key-only mirror with no legacy certificate: %X, err=%v", object, err)
	}
	key, err := piv.ParsePublicKeyObject(object)
	if err != nil || !piv.PublicKeysEqual(key, want) {
		t.Fatalf("wrong key in mirror: %v", err)
	}
}

func TestSafeNetCertificateDeletionPreservesMirrorBeforeClearingStandard(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	certificate := mustCreateSafeNetTestCertificate(t)
	cert, err := x509.ParseCertificate(certificate)
	if err != nil {
		t.Fatal(err)
	}
	state := map[uint][]byte{standard: buildCertificateObject(certificate), mirror: buildCertificateObject(certificate)}
	var fail uint
	card, session, writes := safeNetCertificateMutationCard(t, state, &fail)
	adapter := NewAdapter()
	changed, err := adapter.ApplyCertificateChange(session(), slot, nil)
	if err != nil || !changed || !slices.Equal(*writes, []uint{mirror, standard}) || !bytes.Equal(state[standard], []byte{0x53, 0}) {
		t.Fatalf("certificate deletion: changed=%t, writes=%X, standard=%X, err=%v", changed, *writes, state[standard], err)
	}
	requireSafeNetMirrorKey(t, state[mirror], cert.PublicKey.(*ecdsa.PublicKey))
	card.TransmittedCommands = nil
	changed, err = adapter.ApplyCertificateChange(session(), slot, nil)
	if err != nil || changed {
		t.Fatalf("repeat deletion: changed=%t, err=%v", changed, err)
	}
	requireNoSafeNetCertificateWrite(t, card)
}

func TestSafeNetMatchingMixedStandardCertificateIsMigrated(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	key := cert.PublicKey.(*ecdsa.PublicKey)
	point, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	fields := iso7816.EncodeTLV(0x70, der)
	fields = append(fields, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point))...)
	state := map[uint][]byte{standard: iso7816.EncodeTLV(0x53, fields)}
	var fail uint
	_, session, writes := safeNetCertificateMutationCard(t, state, &fail)
	changed, err := NewAdapter().ApplyCertificateChange(session(), slot, der)
	if err != nil || !changed || !slices.Equal(*writes, []uint{mirror, standard}) {
		t.Fatalf("mixed certificate migration: changed=%t, writes=%X, err=%v", changed, *writes, err)
	}
	requireSafeNetMirrorKey(t, state[mirror], key)
	standardObject, err := iso7816.ParseAllTLV(state[standard])
	if err != nil || len(standardObject) != 1 || standardObject[0].Tag != 0x53 {
		t.Fatalf("expected one standard object: %X, err=%v", state[standard], err)
	}
	standardFields, err := iso7816.ParseAllTLV(standardObject[0].Value)
	if err != nil || len(standardFields) != 3 ||
		standardFields[0].Tag != 0x70 || !bytes.Equal(standardFields[0].Value, der) ||
		standardFields[1].Tag != 0x71 || !bytes.Equal(standardFields[1].Value, []byte{0}) ||
		standardFields[2].Tag != 0xFE || len(standardFields[2].Value) != 0 {
		t.Fatalf("expected only the standard certificate fields: %X, err=%v", state[standard], err)
	}
}

func TestSafeNetMirrorRoundTripsFullRSAExponent(t *testing.T) {
	modulus := new(big.Int).Lsh(big.NewInt(1), 2047)
	modulus.SetBit(modulus, 0, 1)
	key := &rsa.PublicKey{N: modulus, E: 0x01010001}
	data, err := encodePublicObject(piv.AlgRSA2048, key)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := piv.ParsePublicKeyObject(data)
	if err != nil || !piv.PublicKeysEqual(stored, key) {
		t.Fatalf("mirror exponent changed: got %v, error %v", stored, err)
	}
}

func TestSafeNetCertificateMutationRejectsEmptyCertificate(t *testing.T) {
	card := emulator.NewCard()
	session := adapters.NewSession(piv.NewClient(card))
	adapter := NewAdapter()
	const slot = piv.SlotAuthentication
	if err := adapter.PutCertificate(session, slot, nil); err == nil {
		t.Fatal("PutCertificate accepted nil")
	}
	if _, err := adapter.CertificateChangeNeeded(session, slot, []byte{}); err == nil {
		t.Fatal("preview accepted empty certificate")
	}
	if _, err := adapter.ApplyCertificateChange(session, slot, []byte{}); err == nil {
		t.Fatal("apply accepted empty certificate")
	}
	if len(card.TransmittedCommands) != 0 {
		t.Fatalf("invalid certificate sent %d commands", len(card.TransmittedCommands))
	}
}
