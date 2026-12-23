package safenet

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const fusionRSAReader = "SafeNet eToken Fusion 00 00"

type fusionRSATestObject struct {
	public                    *rsa.PublicKey
	canonical, short, certDER []byte
}

func newFusionRSATestObject(t *testing.T, bits int) fusionRSATestObject {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(int64(bits))}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	fields := slices.Concat(iso7816.EncodeTLV(0x81, key.N.Bytes()), []byte{0x82, 0x03, 0x01, 0x00, 0x01})
	canonical := iso7816.EncodeTLV(0x53, append(iso7816.EncodeTLV(0x7F49, fields), 0x71, 0x01, 0x00, 0xFE, 0x00))
	short := bytes.Clone(canonical)
	// Only the 7F49 length is short. Its low byte is 07 or 87 on the wire.
	short[8] -= 2
	return fusionRSATestObject{public: &key.PublicKey, canonical: canonical, short: short, certDER: der}
}

func TestSafeNetFusionShortRSAPublicObject(t *testing.T) {
	objects := []fusionRSATestObject{newFusionRSATestObject(t, 2048), newFusionRSATestObject(t, 3072)}
	for index, object := range objects {
		other := objects[1-index]
		t.Run(fmt.Sprintf("RSA%d", object.public.N.BitLen()), func(t *testing.T) {
			raw := bytes.Clone(object.short)
			if canonical := publicObjectForParsing(true, piv.ObjectCertPIVAuth, raw); !bytes.Equal(canonical, object.canonical) || !bytes.Equal(raw, object.short) {
				t.Fatal("normalization did not produce a canonical copy and preserve the original")
			}
			if key, err := piv.ParsePublicKeyObject(raw); key != nil || !errors.Is(err, piv.ErrMalformedPublicObject) {
				t.Fatalf("strict PIV parse of short RSA object = %v", err)
			}
			t.Run("independent copies", func(t *testing.T) { testFusionRSAIndependentCopies(t, object, other) })
			t.Run("conflicting copies", func(t *testing.T) { testFusionRSAConflictingCopies(t, object, other) })
			t.Run("malformed objects", func(t *testing.T) { testFusionRSAMalformedObjects(t, object) })
			t.Run("retired slots", func(t *testing.T) { testFusionRetiredRSAObjects(t, object, other) })
		})
	}
}

func testFusionRSAIndependentCopies(t *testing.T, object, other fusionRSATestObject) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	for _, tc := range []struct {
		name        string
		state       map[uint][]byte
		shortTag    uint
		previewErr  error
		writeOrder  []uint
		mirrorAfter []byte
	}{
		{"standard only", map[uint][]byte{standard: object.short}, standard, nil, []uint{mirror, standard}, object.canonical},
		{"mirror only", map[uint][]byte{mirror: object.short}, mirror, nil, []uint{standard}, object.short},
		{"canonical standard and short mirror", map[uint][]byte{standard: object.canonical, mirror: object.short}, mirror, adapters.ErrCertificateKeyStorageUnavailable, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fail uint
			card, newSession, writes := safeNetCertificateMutationCard(t, tc.state, &fail)
			session := newSession().Clone(adapters.WithReaderName(fusionRSAReader))
			a := NewAdapter()
			d, err := a.DescribeSlot(session, slot)
			if err != nil || d.PublicKeyError != nil || d.KeyState != adapters.SlotStateUnknown || d.KeyPresent ||
				d.KeyUnknownReason != adapters.KeyUnknownReasonUnobservable || d.CertState != adapters.SlotStateAbsent ||
				d.PublicKeySource != adapters.PublicKeySourceStoredTemplate || d.PublicKeyRecovered ||
				d.KeyAlgorithm != fmt.Sprintf("rsa%d", object.public.N.BitLen()) || !piv.PublicKeysEqual(d.PublicKey, object.public) {
				t.Fatalf("unexpected description for short RSA object: %+v, %v", d, err)
			}
			if key, err := a.ReadPublicKey(session, slot); err != nil || !piv.PublicKeysEqual(key, object.public) {
				t.Fatalf("read short RSA public key: %v", err)
			}
			if der, err := a.ReadCertificate(session, slot); der != nil || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("read certificate from template-only slot: %v", err)
			}
			plan, err := a.PlanKeyDeletion(session, slot)
			if err != nil || !plan.Needed() || plan.Strategy != adapters.KeyDeletionVendorReset || plan.PrivateKeyState != adapters.SlotStateUnknown {
				t.Fatalf("key deletion plan = %+v, %v", plan, err)
			}
			if needed, err := a.CertificateChangeNeeded(session, slot, object.certDER); !errors.Is(err, tc.previewErr) || needed != (tc.previewErr == nil) {
				t.Fatalf("matching certificate preview = %t, %v", needed, err)
			}
			if err := a.PutCertificate(session, slot, other.certDER); !errors.Is(err, adapters.ErrCertificateKeyMismatch) {
				t.Fatalf("mismatched certificate import = %v", err)
			}
			if raw, err := session.Client.GetData(tc.shortTag); err != nil || !bytes.Equal(raw, object.short) {
				t.Fatalf("raw GET DATA changed after inspection: %v", err)
			}
			requireNoSafeNetCertificateWrite(t, card)
			if tc.previewErr != nil {
				return
			}
			if err := a.PutCertificate(session, slot, object.certDER); err != nil || !slices.Equal(*writes, tc.writeOrder) {
				t.Fatalf("matching certificate import wrote %X: %v", *writes, err)
			}
			if !bytes.Equal(tc.state[mirror], tc.mirrorAfter) {
				t.Fatal("matching certificate import changed the expected mirror encoding")
			}
			if der, err := a.ReadCertificate(session, slot); err != nil || !bytes.Equal(der, object.certDER) {
				t.Fatalf("read imported certificate: %v", err)
			}
			if key, err := a.ReadPublicKey(session, slot); err != nil || !piv.PublicKeysEqual(key, object.public) {
				t.Fatalf("read public key after certificate import: %v", err)
			}
			card.TransmittedCommands = nil
			if changed, err := a.ApplyCertificateChange(session, slot, object.certDER); err != nil || changed {
				t.Fatalf("repeated matching certificate import = %t, %v", changed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}

func testFusionRSAConflictingCopies(t *testing.T, object, other fusionRSATestObject) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	generation, _ := generationObjectTag(slot)
	storage := &safeNetScenarioEmulator{objects: map[uint][]byte{standard: object.short, mirror: other.canonical}}
	card := NewDeleteKeyEmulatorCard()
	card.RegisterHandler(isGetDataCommand, storage.handleGetData)
	card.RegisterHandler(isPutDataCommand, storage.handlePutData)
	session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(fusionRSAReader), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	a := NewAdapter()
	if key, err := a.ReadPublicKey(session, slot); key != nil || !errors.Is(err, piv.ErrPublicKeyConflict) {
		t.Fatalf("read conflicting public copies: %v", err)
	}
	if err := a.PutCertificate(session, slot, object.certDER); !errors.Is(err, piv.ErrPublicKeyConflict) {
		t.Fatalf("certificate import with conflicting public copies: %v", err)
	}
	if err := a.DeleteCertificate(session, slot); !errors.Is(err, piv.ErrPublicKeyConflict) {
		t.Fatalf("certificate deletion with conflicting public copies: %v", err)
	}
	if plan, err := a.PlanKeyDeletion(session, slot); err != nil || !plan.Needed() || plan.PrivateKeyState != adapters.SlotStateUnknown {
		t.Fatalf("key deletion plan with conflicting public copies = %+v, %v", plan, err)
	}
	requireNoSafeNetCertificateWrite(t, card)
	if result, err := a.ResetSlotWithResult(session, slot); err != nil || result.Outcome != adapters.KeyDeletionPhysical {
		t.Fatalf("explicit reset with conflicting public copies = %+v, %v", result, err)
	}
	if !bytes.Equal(storage.objects[standard], []byte{0x53, 0x00}) || !bytes.Equal(storage.objects[mirror], []byte{0x53, 0x00}) ||
		!bytes.Equal(storage.objects[generation], []byte{0x7F, 0x49, 0x00}) {
		t.Fatal("explicit reset did not clear both conflicting copies and generation data")
	}
}

type fusionRSAMalformedVariant struct {
	name   string
	data   []byte
	mirror bool
}

func fusionRSAMalformedVariants(object fusionRSATestObject) []fusionRSAMalformedVariant {
	edit := func(index int, value byte) []byte {
		data := bytes.Clone(object.short)
		data[index] = value
		return data
	}
	return []fusionRSAMalformedVariant{
		{name: "short outer length", data: edit(3, object.short[3]-1)},
		{name: "one short template byte", data: edit(8, object.short[8]+1)},
		{name: "three short template bytes", data: edit(8, object.short[8]-1)},
		{name: "wrong trailer", data: edit(len(object.short)-3, 1), mirror: true},
		{name: "extra outer bytes", data: slices.Concat(object.short, []byte{0x72, 0x00}), mirror: true},
		{name: "extra inner field", data: append(edit(3, object.short[3]+2), 0x72, 0x00), mirror: true},
		{name: "invalid exponent", data: edit(len(object.short)-6, 0)},
		{name: "truncated modulus", data: slices.Delete(bytes.Clone(object.short), 13, 14)},
		{name: "wrong modulus length", data: edit(12, object.short[12]+1)},
		{name: "invalid modulus width", data: edit(13, 0x7F)},
	}
}

func testFusionRSAMalformedObjects(t *testing.T, object fusionRSATestObject) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	testMalformed := func(t *testing.T, reader string, tag uint, data []byte) {
		t.Helper()
		var fail uint
		state := map[uint][]byte{standard: object.canonical, mirror: object.canonical}
		state[tag] = data
		card, newSession, _ := safeNetCertificateMutationCard(t, state, &fail)
		session := newSession().Clone(adapters.WithReaderName(reader))
		a := NewAdapter()
		if key, err := a.ReadPublicKey(session, slot); key != nil || !errors.Is(err, piv.ErrMalformedPublicObject) {
			t.Fatalf("malformed public object read = %v", err)
		}
		requireFusionRSAPreflightFailure(t, a, session, slot, object.certDER, piv.ErrMalformedPublicObject)
		requireNoSafeNetCertificateWrite(t, card)
	}
	for _, variant := range fusionRSAMalformedVariants(object) {
		t.Run(variant.name, func(t *testing.T) {
			tag := standard
			if variant.mirror {
				tag = mirror
			}
			testMalformed(t, fusionRSAReader, tag, variant.data)
		})
	}
	t.Run("generic SafeNet", func(t *testing.T) {
		testMalformed(t, "SafeNet eToken 5110", standard, object.short)
	})

	t.Run("failed GET RESPONSE", func(t *testing.T) {
		var fail uint
		card, _, _ := safeNetCertificateMutationCard(t, map[uint][]byte{mirror: object.canonical}, &fail)
		card.SetResponse(0xC0, nil, iso7816.SwWrongData)
		const fragmentLength = 256
		more := 0x6100 | uint16(len(object.short)-fragmentLength)
		transport := &mutationFaultCard{Card: card, intercept: func(raw []byte) ([]byte, error, bool) {
			if isReadObject(raw, standard) {
				return emulator.BuildResponse(object.short[:fragmentLength], more), nil, true
			}
			return nil, nil, false
		}}
		session := adapters.NewSession(piv.NewClient(transport), adapters.WithReaderName(fusionRSAReader), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
		a := NewAdapter()
		failure := iso7816.StatusError(iso7816.SwWrongData)
		if key, err := a.ReadPublicKey(session, slot); key != nil || !errors.Is(err, failure) {
			t.Fatalf("failed continuation read = %v", err)
		}
		if cert, err := a.ReadCertificate(session, slot); cert != nil || !errors.Is(err, failure) {
			t.Fatalf("certificate read with failed continuation = %v", err)
		}
		requireFusionRSAPreflightFailure(t, a, session, slot, object.certDER, failure)
		requireNoSafeNetCertificateWrite(t, card)
	})
}

func requireFusionRSAPreflightFailure(t *testing.T, a *Adapter, session *adapters.Session, slot piv.Slot, certDER []byte, want error) {
	t.Helper()
	if needed, err := a.CertificateChangeNeeded(session, slot, certDER); needed || !errors.Is(err, want) {
		t.Fatalf("certificate change preview = %t, %v, want %v", needed, err, want)
	}
	if err := a.PutCertificate(session, slot, certDER); !errors.Is(err, want) {
		t.Fatalf("certificate change = %v, want %v", err, want)
	}
	if plan, err := a.PlanKeyDeletion(session, slot); plan.Needed() || !errors.Is(err, want) {
		t.Fatalf("key deletion plan = %+v, %v, want %v", plan, err, want)
	}
	if err := a.ResetSlot(session, slot); !errors.Is(err, want) {
		t.Fatalf("explicit reset = %v, want %v", err, want)
	}
}
