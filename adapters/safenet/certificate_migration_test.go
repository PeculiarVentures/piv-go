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
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestPutCertificatePreservesOnlyCertificateDuringMirrorMigration(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	old := mustCreateSafeNetTestCertificate(t)
	key, err := piv.CertificatePublicKey(old)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2)}
	replacement, err := x509.CreateCertificate(rand.Reader, cert, cert, key, issuer)
	if err != nil {
		t.Fatal(err)
	}
	template, err := encodePublicObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	templateObject, _, err := iso7816.ParseTLV(template)
	if err != nil {
		t.Fatal(err)
	}
	object := iso7816.EncodeTLV(0x53, append(iso7816.EncodeTLV(0x70, old), templateObject.Value...))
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
			state := map[uint][]byte{mirror: object}
			fail := tc.fail
			card, session, writes := safeNetCertificateMutationCard(t, state, &fail)
			adapter := NewAdapter()
			err := adapter.PutCertificate(session(), slot, replacement)
			if tc.fail == 0 && err != nil || tc.fail != 0 && !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("write error = %v", err)
			}
			var partial *adapters.SlotMutationError
			if errors.As(err, &partial) != tc.partial || partial != nil && (partial.Stage != "preserve mirror public key" || !partial.CertificateWriteAttempted || partial.PrivateKeyMayHaveChanged) {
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
			if tc.fail == 0 && !bytes.Equal(state[mirror], template) {
				t.Fatalf("migration did not retain the matching template: %X", state[mirror])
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
			if !bytes.Equal(state[mirror], template) {
				t.Fatalf("retry did not retain the matching template: %X", state[mirror])
			}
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
	t.Run("mirror uncertain before certificate write", func(t *testing.T) {
		state := map[uint][]byte{standard: template}
		var fail uint
		card, _, writes := safeNetCertificateMutationCard(t, state, &fail)
		transport := &safeNetIgnoredObjectWrite{Card: card, query: iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(mirror)), status: 0x6581}
		session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
		err := NewAdapter().PutCertificate(session, slot, replacement)
		var partial *adapters.SlotMutationError
		if !iso7816.IsStatus(err, transport.status) || !errors.As(err, &partial) ||
			partial.Stage != "preserve mirror public key" || partial.CertificateWriteAttempted ||
			transport.ignored != 1 || len(*writes) != 0 {
			t.Fatalf("mirror preservation failure: ignored=%d, writes=%X, err=%v", transport.ignored, *writes, err)
		}
	})
}

func safeNetCertificateMutationCard(t *testing.T, state map[uint][]byte, fail *uint) (*emulator.Card, func() *adapters.Session, *[]uint) {
	t.Helper()
	return safeNetCertificateMutationCardWithAliases(t, state, fail, nil)
}

func safeNetCertificateMutationCardWithAliases(t *testing.T, state map[uint][]byte, fail *uint, aliases map[uint]uint) (*emulator.Card, func() *adapters.Session, *[]uint) {
	t.Helper()
	storageTag := func(tag uint) uint {
		if target, ok := aliases[tag]; ok {
			return target
		}
		return tag
	}
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	enqueueManagementAuthenticate(card)
	card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		tag, err := dataTagFromGetDataCommand(raw)
		if err != nil {
			return nil, err
		}
		if value, ok := state[storageTag(tag)]; ok {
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
			state[storageTag(tag)] = value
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

func requireSafeNetMirrorKey(t *testing.T, object []byte, want *ecdsa.PublicKey, recovered bool) {
	t.Helper()
	d := adapterslots.DescribeDataObject(object, nil)
	if d.PublicKeyError != nil || d.CertState != adapters.SlotStateAbsent || d.PublicKeySource != adapters.PublicKeySourceStoredTemplate ||
		d.PublicKeyRecovered != recovered || !piv.PublicKeysEqual(d.PublicKey, want) {
		t.Fatalf("wrong key or provenance in mirror: %+v", d)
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
	requireSafeNetMirrorKey(t, state[mirror], cert.PublicKey.(*ecdsa.PublicKey), true)
	card.TransmittedCommands = nil
	changed, err = adapter.ApplyCertificateChange(session(), slot, nil)
	if err != nil || changed {
		t.Fatalf("repeat deletion: changed=%t, err=%v", changed, err)
	}
	requireNoSafeNetCertificateWrite(t, card)
}

func TestSafeNetFusionSharedCertificateLifecycle(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	first := mustCreateSafeNetTestCertificate(t)
	cert, err := x509.ParseCertificate(first)
	if err != nil {
		t.Fatal(err)
	}
	key := cert.PublicKey.(*ecdsa.PublicKey)
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	renewal := &x509.Certificate{SerialNumber: big.NewInt(2)}
	renewed, err := x509.CreateCertificate(rand.Reader, renewal, renewal, key, issuer)
	if err != nil {
		t.Fatal(err)
	}
	template, err := encodePublicObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	label := "eToken Fusion NFC PIV"
	identity := iso7816.EncodeTLV(0x53, append([]byte{0x80, 0x00, 0x11, 0x01, byte(len(label))}, label...))
	state := map[uint][]byte{standard: template, 0x5FFF12: identity}
	var fail uint
	card, session, writes := safeNetCertificateMutationCardWithAliases(t, state, &fail, map[uint]uint{mirror: standard})
	card.ResponseQueues[0x87] = nil
	adapter := NewAdapter()

	assertChange := func(der []byte, wantWrites ...uint) {
		t.Helper()
		card.TransmittedCommands = nil
		*writes = nil
		needed, err := adapter.CertificateChangeNeeded(session(), slot, der)
		if err != nil || needed != (len(wantWrites) != 0) {
			t.Fatalf("change preview: needed=%t, err=%v", needed, err)
		}
		requireNoSafeNetCertificateWrite(t, card)
		if len(wantWrites) != 0 {
			enqueueManagementAuthenticate(card)
		}
		changed, err := adapter.ApplyCertificateChange(session(), slot, der)
		if err != nil || changed != needed || !slices.Equal(*writes, wantWrites) {
			t.Fatalf("change: changed=%t, writes=%X, want=%X, err=%v", changed, *writes, wantWrites, err)
		}
		if !changed {
			requireNoSafeNetCertificateWrite(t, card)
		}
		for _, command := range card.TransmittedCommands {
			if command[1] == 0x20 || command[1] == 0x87 && command[3] != 0x9B {
				t.Fatalf("unexpected PIN verification or private-key operation: %X", command)
			}
		}
	}

	assertChange(first, standard)
	if !bytes.Equal(state[standard], buildCertificateObject(first)) {
		t.Fatal("initial import did not store the certificate in the shared object")
	}
	card.TransmittedCommands = nil
	foreign := mustCreateSafeNetTestCertificate(t)
	changed, err := adapter.ApplyCertificateChange(session(), slot, foreign)
	if changed || !errors.Is(err, piv.ErrPublicKeyConflict) || !bytes.Equal(state[standard], buildCertificateObject(first)) {
		t.Fatalf("mismatch: changed=%t, err=%v", changed, err)
	}
	requireNoSafeNetCertificateWrite(t, card)

	assertChange(first)
	assertChange(renewed, standard)
	got, err := adapter.ReadCertificate(session(), slot)
	if err != nil || !bytes.Equal(got, renewed) {
		t.Fatalf("renewed certificate readback: %v", err)
	}
	assertChange(nil, mirror)
	requireSafeNetMirrorKey(t, state[standard], key, true)
	gotKey, err := adapter.ReadPublicKey(session(), slot)
	if err != nil || !piv.PublicKeysEqual(gotKey, key) {
		t.Fatalf("recovered public key readback: %v", err)
	}
	assertChange(nil)
	assertChange(renewed, standard)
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
	requireSafeNetMirrorKey(t, state[mirror], key, false)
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

func TestSafeNetCertificateInstallationDistinguishesIndependentAndRecoveredTemplates(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	old, replacement := mustCreateSafeNetTestCertificate(t), mustCreateSafeNetTestCertificate(t)
	oldKey, err := piv.CertificatePublicKey(old)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := piv.CertificatePublicKey(replacement)
	if err != nil {
		t.Fatal(err)
	}
	oldTemplate, err := encodePublicObject(piv.AlgECCP256, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	newTemplate, err := encodePublicObject(piv.AlgECCP256, newKey)
	if err != nil {
		t.Fatal(err)
	}
	oldRecovery, err := piv.EncodeRecoveredPublicKeyTemplateObject(piv.AlgECCP256, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	newRecovery, err := piv.EncodeRecoveredPublicKeyTemplateObject(piv.AlgECCP256, newKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name             string
		standard, mirror []byte
		wantMirror       []byte
		writes           []uint
		wantErr          error
	}{
		{name: "first import without evidence", wantErr: adapters.ErrCertificateKeyUnavailable},
		{name: "replace certificate-only slot", standard: buildCertificateObject(old), wantErr: adapters.ErrCertificateKeyUnavailable},
		{name: "same certificate without evidence", standard: buildCertificateObject(replacement), wantErr: adapters.ErrCertificateKeyUnavailable},
		{name: "different recovered mirror", mirror: oldRecovery, wantErr: adapters.ErrCertificateKeyMismatch},
		{name: "different recovered standard", standard: oldRecovery, wantErr: adapters.ErrCertificateKeyMismatch},
		{name: "migrate matching recovered standard", standard: newRecovery, wantMirror: newRecovery, writes: []uint{mirror, standard}},
		{name: "matching independent standard repairs stale recovery", standard: newTemplate, mirror: oldRecovery, wantMirror: newTemplate, writes: []uint{mirror, standard}},
		{name: "keep matching recovered mirror", mirror: newRecovery, wantMirror: newRecovery, writes: []uint{standard}},
		{name: "keep matching independent mirror", mirror: newTemplate, wantMirror: newTemplate, writes: []uint{standard}},
		{name: "independent mirror disagrees with incoming certificate", mirror: oldTemplate, wantErr: adapters.ErrCertificateKeyMismatch},
		{name: "independent standard disagrees with incoming certificate", standard: oldTemplate, wantErr: adapters.ErrCertificateKeyMismatch},
		{name: "independent mirror disagrees with existing certificate", standard: buildCertificateObject(old), mirror: newTemplate, wantErr: adapters.ErrCertificateKeyInconsistent},
		{name: "independent standard disagrees with existing mirror certificate", standard: newTemplate, mirror: buildCertificateObject(old), wantErr: adapters.ErrCertificateKeyInconsistent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := make(map[uint][]byte)
			if tc.standard != nil {
				state[standard] = tc.standard
			}
			if tc.mirror != nil {
				state[mirror] = tc.mirror
			}
			var fail uint
			card, session, writes := safeNetCertificateMutationCard(t, state, &fail)
			adapter := NewAdapter()
			needed, err := adapter.CertificateChangeNeeded(session(), slot, replacement)
			if needed != (tc.wantErr == nil) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("preview = %t, %v; want error %v", needed, err, tc.wantErr)
			}
			requireNoSafeNetCertificateWrite(t, card)
			changed, err := adapter.ApplyCertificateChange(session(), slot, replacement)
			if changed != needed || !errors.Is(err, tc.wantErr) || errors.Is(err, adapters.ErrCertificateSlotEmpty) {
				t.Fatalf("apply = %t, %v; want error %v", changed, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				requireNoSafeNetCertificateWrite(t, card)
				if len(*writes) != 0 || !bytes.Equal(state[standard], tc.standard) || !bytes.Equal(state[mirror], tc.mirror) {
					t.Fatal("rejected import changed slot storage")
				}
				return
			}
			if !slices.Equal(*writes, tc.writes) || !bytes.Equal(state[mirror], tc.wantMirror) {
				t.Fatalf("writes = %X, mirror = %X; want writes %X, mirror %X", *writes, state[mirror], tc.writes, tc.wantMirror)
			}
			card.TransmittedCommands = nil
			if changed, err := adapter.ApplyCertificateChange(session(), slot, replacement); changed || err != nil {
				t.Fatalf("repeated import = %t, %v", changed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}

func TestSafeNetDeleteInvalidCertificateRetainsIndependentTemplate(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	key, err := piv.CertificatePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	template, err := encodePublicObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	fields, _, err := iso7816.ParseTLV(template)
	if err != nil {
		t.Fatal(err)
	}
	badDER := []byte{0x30, 0x01, 0x00}
	badObject := buildCertificateObject(badDER)
	badMixed := iso7816.EncodeTLV(0x53, append(iso7816.EncodeTLV(0x70, badDER), fields.Value...))
	badGZIP := iso7816.EncodeTLV(0x53, append(iso7816.EncodeTLV(0x70, []byte{1, 2}), 0x71, 0x01, 0x01))
	empty := iso7816.EncodeTLV(0x53, nil)
	for _, tc := range []struct {
		name                     string
		standard, mirror         []byte
		wantStandard, wantMirror []byte
		writes                   []uint
	}{
		{"bad standard DER", badObject, template, empty, template, []uint{standard}},
		{"bad mirror GZIP", template, badGZIP, template, empty, []uint{mirror}},
		{"bad mixed standard", badMixed, nil, empty, template, []uint{mirror, standard}},
		{"bad mixed mirror", nil, badMixed, nil, template, []uint{mirror}},
		{"bad certificates in both locations", badObject, badMixed, empty, template, []uint{mirror, standard}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := make(map[uint][]byte)
			if tc.standard != nil {
				state[standard] = tc.standard
			}
			if tc.mirror != nil {
				state[mirror] = tc.mirror
			}
			var fail uint
			card, session, writes := safeNetCertificateMutationCard(t, state, &fail)
			adapter := NewAdapter()
			if _, err := adapter.ReadPublicKey(session(), slot); !errors.Is(err, piv.ErrMalformedPublicObject) {
				t.Fatalf("read lost invalid certificate diagnostic: %v", err)
			}
			if needed, err := adapter.CertificateChangeNeeded(session(), slot, der); needed || !errors.Is(err, piv.ErrMalformedPublicObject) {
				t.Fatalf("install preview = %t, %v", needed, err)
			}
			if needed, err := adapter.CertificateChangeNeeded(session(), slot, nil); !needed || err != nil {
				t.Fatalf("delete preview = %t, %v", needed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
			if changed, err := adapter.ApplyCertificateChange(session(), slot, nil); !changed || err != nil {
				t.Fatalf("delete = %t, %v", changed, err)
			}
			if !slices.Equal(*writes, tc.writes) || !bytes.Equal(state[standard], tc.wantStandard) || !bytes.Equal(state[mirror], tc.wantMirror) {
				t.Fatalf("writes = %X, standard = %X, mirror = %X; want writes %X, standard %X, mirror %X", *writes, state[standard], state[mirror], tc.writes, tc.wantStandard, tc.wantMirror)
			}
			if got, err := adapter.ReadPublicKey(session(), slot); err != nil || !piv.PublicKeysEqual(got, key) {
				t.Fatalf("independent key unavailable after delete: %v, %v", got, err)
			}
			card.TransmittedCommands = nil
			if changed, err := adapter.ApplyCertificateChange(session(), slot, nil); changed || err != nil {
				t.Fatalf("repeated delete = %t, %v", changed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}

func TestSafeNetInvalidCertificateDeletionPreservesIndependentKeyAcrossRetry(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	key, err := piv.CertificatePublicKey(mustCreateSafeNetTestCertificate(t))
	if err != nil {
		t.Fatal(err)
	}
	template, err := encodePublicObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	fields, _, err := iso7816.ParseTLV(template)
	if err != nil {
		t.Fatal(err)
	}
	badMixed := iso7816.EncodeTLV(0x53, append(iso7816.EncodeTLV(0x70, []byte{1, 2}), fields.Value...))
	state := map[uint][]byte{standard: badMixed}
	fail := standard
	card, session, writes := safeNetCertificateMutationCard(t, state, &fail)
	adapter := NewAdapter()
	changed, err := adapter.ApplyCertificateChange(session(), slot, nil)
	var partial *adapters.SlotMutationError
	if changed || !errors.As(err, &partial) || partial.Stage != "clear standard certificate" || partial.PrivateKeyMayHaveChanged ||
		!slices.Equal(*writes, []uint{mirror, standard}) || !bytes.Equal(state[mirror], template) || !bytes.Equal(state[standard], badMixed) {
		t.Fatalf("partial delete = %t, %v; writes=%X, standard=%X, mirror=%X", changed, err, *writes, state[standard], state[mirror])
	}
	fail, *writes = 0, nil
	enqueueManagementAuthenticate(card)
	changed, err = adapter.ApplyCertificateChange(session(), slot, nil)
	if !changed || err != nil || !slices.Equal(*writes, []uint{standard}) || !bytes.Equal(state[mirror], template) {
		t.Fatalf("retry delete = %t, %v; writes=%X, mirror=%X", changed, err, *writes, state[mirror])
	}
}

func TestSafeNetInvalidCertificateRemovalRefusesUntrustedStorage(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	key, err := piv.CertificatePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	template, err := encodePublicObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := piv.EncodeRecoveredPublicKeyTemplateObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	badDER := []byte{0x30, 0x01, 0x00}
	certField := iso7816.EncodeTLV(0x70, badDER)
	badObject := buildCertificateObject(badDER)
	for _, tc := range []struct {
		name             string
		standard, mirror []byte
	}{
		{"bad DER without a template", badObject, nil},
		{"bad DER with only a recovered template", badObject, recovered},
		{"foreign field with bad DER", iso7816.EncodeTLV(0x53, append(certField, 0x42, 0x00)), template},
		{"duplicate certificate field", iso7816.EncodeTLV(0x53, append(certField, certField...)), template},
		{"invalid CertInfo", iso7816.EncodeTLV(0x53, append(certField, 0x71, 0x01, 0xFF)), template},
		{"invalid template with bad DER", iso7816.EncodeTLV(0x53, append(certField, 0x7F, 0x49, 0x01, 0x86)), template},
		{"unreadable TLV", []byte{0x53, 0x01, 0x70}, template},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := map[uint][]byte{standard: tc.standard}
			if tc.mirror != nil {
				state[mirror] = tc.mirror
			}
			var fail uint
			card, session, _ := safeNetCertificateMutationCard(t, state, &fail)
			adapter := NewAdapter()
			for _, certificate := range [][]byte{nil, der} {
				if needed, err := adapter.CertificateChangeNeeded(session(), slot, certificate); needed || !errors.Is(err, piv.ErrMalformedPublicObject) {
					t.Fatalf("preview = %t, %v", needed, err)
				}
				if changed, err := adapter.ApplyCertificateChange(session(), slot, certificate); changed || !errors.Is(err, piv.ErrMalformedPublicObject) {
					t.Fatalf("apply = %t, %v", changed, err)
				}
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}

func TestSafeNetInvalidCertificateRemovalPropagatesOtherObjectReadFailure(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	key, err := piv.CertificatePublicKey(mustCreateSafeNetTestCertificate(t))
	if err != nil {
		t.Fatal(err)
	}
	template, err := encodePublicKeyTemplate(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	badMixed := iso7816.EncodeTLV(0x53, append(iso7816.EncodeTLV(0x70, []byte{1, 2}), template...))
	transportErr := errors.New("test SafeNet card disconnected")
	for _, readErr := range []error{iso7816.StatusError(iso7816.SwSecurityNotSatisfied), transportErr} {
		t.Run(readErr.Error(), func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				tag, err := dataTagFromGetDataCommand(raw)
				if err != nil {
					return nil, err
				}
				switch tag {
				case standard:
					return emulator.BuildSuccessResponse(badMixed), nil
				case mirror:
					if status, ok := iso7816.StatusWordFromError(readErr); ok {
						return emulator.BuildResponse(nil, status), nil
					}
					return nil, readErr
				default:
					t.Fatalf("unexpected GET DATA object %X", tag)
					return nil, nil
				}
			})
			session := adapters.NewSession(piv.NewClient(card))
			adapter := NewAdapter()
			if needed, err := adapter.CertificateChangeNeeded(session, slot, nil); needed || !errors.Is(err, readErr) {
				t.Fatalf("delete preview = %t, %v; want %v", needed, err, readErr)
			}
			if changed, err := adapter.ApplyCertificateChange(session, slot, nil); changed || !errors.Is(err, readErr) {
				t.Fatalf("delete = %t, %v; want %v", changed, err, readErr)
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}
