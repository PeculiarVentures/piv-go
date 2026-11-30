package yubikey

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const signatureStandaloneTag = 0x5FFF9C

type certificateStorage struct {
	*emulator.Card
	objects    map[uint][]byte
	readError  map[uint]uint16
	writeError map[uint]uint16
	writes     []uint
}

func newCertificateStorage(t *testing.T, standard, standalone []byte) *certificateStorage {
	t.Helper()
	storage := &certificateStorage{
		Card:       emulator.NewCard(),
		objects:    map[uint][]byte{piv.ObjectCertDigitalSig: standard, signatureStandaloneTag: standalone},
		readError:  make(map[uint]uint16),
		writeError: make(map[uint]uint16),
	}
	for tag := range storage.objects {
		storage.RegisterPrefixHandler(yubiKeyGetDataPrefix(tag), func(_ *emulator.Card, _ []byte) ([]byte, error) {
			if status := storage.readError[tag]; status != 0 {
				return emulator.BuildResponse(nil, status), nil
			}
			data := storage.objects[tag]
			if data == nil {
				return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
			}
			return emulator.BuildSuccessResponse(data), nil
		})
	}
	var chunks []byte
	storage.RegisterINSHandler(0xDB, func(card *emulator.Card, command []byte) ([]byte, error) {
		if !card.InTransaction {
			t.Fatalf("PUT DATA outside card transaction: %X", command)
		}
		cmd, err := iso7816.ParseCommand(command)
		if err != nil {
			t.Fatal(err)
		}
		chunks = append(chunks, cmd.Data...)
		if cmd.Cla == 0x10 {
			return emulator.BuildSuccessResponse(nil), nil
		}
		selector, data, err := iso7816.ParseTLV(chunks)
		chunks = nil
		if err != nil || selector.Tag != 0x5C {
			t.Fatalf("invalid PUT DATA: %X, err=%v", command, err)
		}
		for tag := range storage.objects {
			if bytes.Equal(selector.Value, iso7816.EncodeTag(tag)) {
				storage.writes = append(storage.writes, tag)
				if status := storage.writeError[tag]; status != 0 {
					return emulator.BuildResponse(nil, status), nil
				}
				storage.objects[tag] = data
				return emulator.BuildSuccessResponse(nil), nil
			}
		}
		t.Fatalf("unexpected PUT DATA object: %X", command)
		return nil, nil
	})
	return storage
}

func changeTestCertificate(t *testing.T, card *emulator.Card, a *Adapter, s *adapters.Session, der []byte, want bool, wantErr error) {
	t.Helper()
	card.TransmittedCommands = nil
	needed, err := a.CertificateChangeNeeded(s, piv.SlotSignature, der)
	if needed != want || !errors.Is(err, wantErr) {
		t.Fatalf("preview needed=%t, err=%v, want %t, %v", needed, err, want, wantErr)
	}
	requireNoKeyMutation(t, card)
	if want {
		enqueueManagementAuth(card)
	}
	changed, err := a.ApplyCertificateChange(s, piv.SlotSignature, der)
	if changed != want || !errors.Is(err, wantErr) {
		t.Fatalf("apply changed=%t, err=%v, want %t, %v", changed, err, want, wantErr)
	}
	if !want {
		requireNoKeyMutation(t, card)
	}
}

func TestYubiKeyCertificateRepairUsesNativePublicKey(t *testing.T) {
	oldDER, newDER := mustCreateYubiKeyTestCertificate(t), mustCreateYubiKeyTestCertificate(t)
	oldKey, err := piv.CertificatePublicKey(oldDER)
	if err != nil {
		t.Fatal(err)
	}
	currentKey, err := parseTestCertificatePublicKey(t, newDER)
	if err != nil {
		t.Fatal(err)
	}
	staleStandalone, err := piv.EncodePublicKeyObject(piv.AlgECCP256, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	staleRecovered, err := piv.EncodeRecoveredPublicKeyObject(piv.AlgECCP256, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	point := internalutil.MustEncodeUncompressedPoint(currentKey.Curve, currentKey.X, currentKey.Y)
	for _, tc := range []struct {
		name       string
		currentDER []byte
		der        []byte
		standalone []byte
		wantWrites []uint
	}{
		{"replace stale certificate", oldDER, newDER, nil, []uint{piv.ObjectCertDigitalSig}},
		{"delete stale certificate", oldDER, nil, nil, []uint{piv.ObjectCertDigitalSig}},
		{"reject conflicting independent key before replacement", oldDER, newDER, staleStandalone, nil},
		{"delete stale certificate and clear stale standalone", oldDER, nil, staleStandalone, []uint{signatureStandaloneTag, piv.ObjectCertDigitalSig}},
		{"reject conflicting independent key before no-op", newDER, newDER, staleStandalone, nil},
		{"retain matching certificate and clear stale recovery", newDER, newDER, staleRecovered, []uint{signatureStandaloneTag}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			standard := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, tc.currentDER))
			storage := newCertificateStorage(t, standard, tc.standalone)
			storage.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, point))
			a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)

			d, err := a.DescribeSlot(s, piv.SlotSignature)
			if err != nil || !errors.Is(d.PublicKeyError, piv.ErrPublicKeyConflict) || !piv.PublicKeysEqual(d.PublicKey, currentKey) {
				t.Fatalf("ordinary inspection must report the stale copies: %+v, err=%v", d, err)
			}
			changeTestCertificate(t, storage.Card, a, s, oldDER, false, piv.ErrPublicKeyConflict)
			if tc.wantWrites == nil {
				changeTestCertificate(t, storage.Card, a, s, tc.der, false, adapters.ErrCertificateKeyInconsistent)
				if len(storage.writes) != 0 || !bytes.Equal(storage.objects[piv.ObjectCertDigitalSig], standard) || !bytes.Equal(storage.objects[signatureStandaloneTag], tc.standalone) {
					t.Fatal("inconsistent independent key changed slot objects")
				}
				return
			}
			changeTestCertificate(t, storage.Card, a, s, tc.der, true, nil)
			if !slices.Equal(storage.writes, tc.wantWrites) {
				t.Fatalf("PUT DATA sequence %X, want %X", storage.writes, tc.wantWrites)
			}
			d, err = a.DescribeSlot(s, piv.SlotSignature)
			if err != nil || d.PublicKeyError != nil || !d.PublicKeyConsistent || !bytes.Equal(d.CertDER, tc.der) {
				t.Fatalf("inspect repaired slot: %+v, err=%v", d, err)
			}
		})
	}
}

func TestYubiKeyCertificateOnlyCannotAuthorizeImport(t *testing.T) {
	firstDER, nextDER := mustCreateYubiKeyTestCertificate(t), mustCreateYubiKeyTestCertificate(t)
	for _, legacy := range []bool{false, true} {
		name := "standalone"
		if legacy {
			name = "legacy shared object"
		}
		t.Run(name, func(t *testing.T) {
			standard := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, firstDER))
			storage := newCertificateStorage(t, standard, nil)
			if legacy {
				storage.SetSuccessResponse(0xFD, []byte{4, 3, 7})
				storage.writeError[signatureStandaloneTag] = iso7816.SwWrongData
			} else {
				storage.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, nil))
			}
			a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)

			changeTestCertificate(t, storage.Card, a, s, firstDER, false, adapters.ErrCertificateKeyUnavailable)
			changeTestCertificate(t, storage.Card, a, s, nextDER, false, adapters.ErrCertificateKeyUnavailable)
			if len(storage.writes) != 0 || !bytes.Equal(storage.objects[piv.ObjectCertDigitalSig], standard) {
				t.Fatal("rejected import changed the certificate-only slot")
			}
			changeTestCertificate(t, storage.Card, a, s, nil, true, nil)
			d, err := a.DescribeSlot(s, piv.SlotSignature)
			if err != nil || d.PublicKeyError != nil || !d.PublicKeyRecovered || d.CertState != adapters.SlotStateAbsent {
				t.Fatalf("inspect recovered public key: %+v, err=%v", d, err)
			}
			changeTestCertificate(t, storage.Card, a, s, nextDER, false, adapters.ErrCertificateKeyMismatch)
			if legacy {
				enqueueManagementAuth(storage.Card)
				changed, err := a.ApplyCertificateChange(s, piv.SlotSignature, firstDER)
				if changed || !errors.Is(err, adapters.ErrCertificateKeyStorageUnavailable) {
					t.Fatalf("legacy import with no preservation location = %t, %v", changed, err)
				}
				return
			}
			changeTestCertificate(t, storage.Card, a, s, firstDER, true, nil)
			changeTestCertificate(t, storage.Card, a, s, firstDER, false, nil)
		})
	}
}

func stubCertificateTestMetadata(t *testing.T, card *emulator.Card, der []byte) {
	t.Helper()
	key, err := parseTestCertificatePublicKey(t, der)
	if err != nil {
		t.Fatal(err)
	}
	point := internalutil.MustEncodeUncompressedPoint(key.Curve, key.X, key.Y)
	card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, point))
}

func TestYubiKeyCertificateReplacementStopsAtFailedStandaloneCleanup(t *testing.T) {
	oldKey := &fixedScalarP256Key().PublicKey
	recovered, err := piv.EncodeRecoveredPublicKeyObject(piv.AlgECCP256, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	storage := newCertificateStorage(t, nil, recovered)
	storage.writeError[signatureStandaloneTag] = iso7816.SwSecurityNotSatisfied
	enqueueManagementAuth(storage.Card)
	a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)
	der := mustCreateYubiKeyTestCertificate(t)
	stubCertificateTestMetadata(t, storage.Card, der)
	changed, err := a.ApplyCertificateChange(s, piv.SlotSignature, der)
	var mutationErr *adapters.SlotMutationError
	if changed || !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) || errors.As(err, &mutationErr) ||
		!strings.Contains(err.Error(), "clear stale standalone public key") {
		t.Fatalf("expected the first write to be rejected without a partial mutation, changed=%t, err=%v", changed, err)
	}
	if !slices.Equal(storage.writes, []uint{signatureStandaloneTag}) || !bytes.Equal(storage.objects[signatureStandaloneTag], recovered) {
		t.Fatalf("replacement attempted a certificate write after cleanup failure: %X", storage.writes)
	}
}

func TestYubiKeyCertificateWriteFailureAccountsForPriorWrites(t *testing.T) {
	der := mustCreateYubiKeyTestCertificate(t)
	stale, err := piv.EncodeRecoveredPublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		standalone []byte
		status     uint16
		partial    bool
	}{
		{"first write rejected", nil, iso7816.SwSecurityNotSatisfied, false},
		{"first write uncertain", nil, 0x6581, true},
		{"rejected after clearing a stale record", stale, iso7816.SwSecurityNotSatisfied, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := newCertificateStorage(t, nil, tc.standalone)
			storage.writeError[piv.ObjectCertDigitalSig] = tc.status
			stubCertificateTestMetadata(t, storage.Card, der)
			enqueueManagementAuth(storage.Card)
			changed, err := NewAdapter().ApplyCertificateChange(newYubiKeyPolicySession(storage.Card), piv.SlotSignature, der)
			var partial *adapters.SlotMutationError
			if changed || !iso7816.IsStatus(err, tc.status) || errors.As(err, &partial) != tc.partial {
				t.Fatalf("changed=%t, error=%v, expected partial=%t", changed, err, tc.partial)
			}
			if partial != nil && (partial.Stage != "write certificate" || partial.PrivateKeyMayHaveChanged) {
				t.Fatalf("unexpected partial error: %+v", partial)
			}
			wantWrites := []uint{piv.ObjectCertDigitalSig}
			if tc.standalone != nil {
				wantWrites = []uint{signatureStandaloneTag, piv.ObjectCertDigitalSig}
				if !bytes.Equal(storage.objects[signatureStandaloneTag], iso7816.EncodeTLV(0x53, nil)) {
					t.Fatal("expected the stale record to be cleared before the failed certificate write")
				}
			}
			if !slices.Equal(storage.writes, wantWrites) {
				t.Fatalf("writes = %X, want %X", storage.writes, wantWrites)
			}
		})
	}
}

func TestYubiKeyCertificateInstallPreservesIndependentLegacyKey(t *testing.T) {
	der := mustCreateYubiKeyTestCertificate(t)
	key, err := parseTestCertificatePublicKey(t, der)
	if err != nil {
		t.Fatal(err)
	}
	point := internalutil.MustEncodeUncompressedPoint(key.Curve, key.X, key.Y)
	template := iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point))
	storage := newCertificateStorage(t, iso7816.EncodeTLV(0x53, template), nil)
	a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)
	otherDER := mustCreateYubiKeyTestCertificate(t)
	changeTestCertificate(t, storage.Card, a, s, otherDER, false, piv.ErrPublicKeyConflict)
	changeTestCertificate(t, storage.Card, a, s, der, true, nil)
	wantWrites := []uint{signatureStandaloneTag, piv.ObjectCertDigitalSig}
	if !slices.Equal(storage.writes, wantWrites) {
		t.Fatalf("PUT DATA sequence %X, want %X", storage.writes, wantWrites)
	}
	d, err := a.DescribeSlot(s, piv.SlotSignature)
	if err != nil || d.PublicKeyError != nil || d.PublicKeyRecovered || d.PublicKeySource != adapters.PublicKeySourceStoredTemplate {
		t.Fatalf("inspect preserved independent key: %+v, err=%v", d, err)
	}
	changeTestCertificate(t, storage.Card, a, s, otherDER, false, piv.ErrPublicKeyConflict)

	storage.objects[piv.ObjectCertDigitalSig] = iso7816.EncodeTLV(0x53, append(template, iso7816.EncodeTLV(0x70, otherDER)...))
	changeTestCertificate(t, storage.Card, a, s, der, false, piv.ErrPublicKeyConflict)
	changeTestCertificate(t, storage.Card, a, s, nil, false, piv.ErrPublicKeyConflict)
}

func TestYubiKeyCertificateImportRefusesKnownUnavailableTemplateStorage(t *testing.T) {
	der := mustCreateYubiKeyTestCertificate(t)
	key, err := parseTestCertificatePublicKey(t, der)
	if err != nil {
		t.Fatal(err)
	}
	point := internalutil.MustEncodeUncompressedPoint(key.Curve, key.X, key.Y)
	template := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
	storage := newCertificateStorage(t, template, nil)
	storage.readError[signatureStandaloneTag] = iso7816.SwWrongData
	a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)
	changeTestCertificate(t, storage.Card, a, s, der, false, adapters.ErrCertificateKeyStorageUnavailable)
	if len(storage.writes) != 0 || !bytes.Equal(storage.objects[piv.ObjectCertDigitalSig], template) {
		t.Fatal("import changed an independently stored template")
	}
}

func TestYubiKeyCorruptCertificateDeletionRequiresIndependentKey(t *testing.T) {
	key := &fixedScalarP256Key().PublicKey
	independent, err := piv.EncodePublicKeyObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := piv.EncodeRecoveredPublicKeyObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	native := encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t))
	invalidDER := iso7816.EncodeTLV(0x70, []byte{0x01, 0x02, 0x03})
	invalidGZIP := append(bytes.Clone(invalidDER), iso7816.EncodeTLV(0x71, []byte{0x01})...)
	unknownCertInfo := append(bytes.Clone(invalidDER), iso7816.EncodeTLV(0x71, []byte{0x02})...)
	mixed := append(bytes.Clone(invalidDER), iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t)))...)
	malformedTemplate := append(bytes.Clone(invalidDER), iso7816.EncodeTLV(0x7F49, []byte{0x86})...)
	duplicate := append(bytes.Clone(invalidDER), invalidDER...)
	for _, tc := range []struct {
		name                         string
		fields, standalone, metadata []byte
		wantErr                      error
	}{
		{"invalid DER with native key", invalidDER, nil, native, nil},
		{"invalid GZIP with independent standalone", invalidGZIP, independent, nil, nil},
		{"invalid DER with independent mixed template", mixed, nil, nil, nil},
		{"invalid DER with recovered standalone only", invalidDER, recovered, nil, piv.ErrMalformedPublicObject},
		{"invalid DER with native algorithm only", invalidDER, nil, encodeSlotMetadataTLV(piv.AlgECCP256, true, nil), piv.ErrMalformedPublicObject},
		{"foreign standalone even with native key", invalidDER, iso7816.EncodeTLV(0x53, invalidDER), native, piv.ErrMalformedPublicObject},
		{"duplicate certificate field", duplicate, nil, native, piv.ErrMalformedPublicObject},
		{"malformed companion template", malformedTemplate, nil, native, piv.ErrMalformedPublicObject},
		{"unsupported CertInfo", unknownCertInfo, nil, native, piv.ErrMalformedPublicObject},
		{"malformed inner TLV", []byte{0x70, 0x80}, nil, native, piv.ErrMalformedPublicObject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := newCertificateStorage(t, iso7816.EncodeTLV(0x53, tc.fields), tc.standalone)
			if tc.metadata != nil {
				storage.SetSuccessResponse(0xF7, tc.metadata)
			}
			a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)
			changeTestCertificate(t, storage.Card, a, s, nil, tc.wantErr == nil, tc.wantErr)
			if tc.wantErr != nil {
				return
			}
			d, err := a.DescribeSlot(s, piv.SlotSignature)
			if err != nil || d.PublicKeyError != nil || d.PublicKeyRecovered || d.CertState != adapters.SlotStateAbsent || !piv.PublicKeysEqual(d.PublicKey, key) {
				t.Fatalf("inspect slot after removing corrupt certificate: %+v, err=%v", d, err)
			}
		})
	}
}

func TestYubiKeyCorruptCertificateDeletionPreservesReadFailures(t *testing.T) {
	const status = iso7816.SwSecurityNotSatisfied
	invalidDER := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, []byte{0x01, 0x02, 0x03}))
	native := encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t))
	for _, tc := range []struct {
		name string
		tag  uint
	}{
		{"standard object", piv.ObjectCertDigitalSig},
		{"standalone object", signatureStandaloneTag},
		{"native metadata", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := newCertificateStorage(t, invalidDER, nil)
			if tc.tag != 0 {
				storage.readError[tc.tag] = status
				storage.SetSuccessResponse(0xF7, native)
			} else {
				storage.SetResponse(0xF7, nil, status)
			}
			a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)
			changeTestCertificate(t, storage.Card, a, s, nil, false, iso7816.StatusError(status))
		})
	}
}
