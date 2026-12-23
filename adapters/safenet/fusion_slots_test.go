package safenet

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionRetiredSlotPublicObjects(t *testing.T) {
	const slot = piv.Slot(0x83)
	key := generateRetiredSlotTestKey(t)
	other := generateRetiredSlotTestKey(t)
	stored := retiredSlotPublicReply(t, key)
	conflict := retiredSlotPublicReply(t, other)
	absent := publicObjectReply{sw: iso7816.SwWrongData}
	missingFile := publicObjectReply{sw: iso7816.SwFileNotFound}
	missingReference := publicObjectReply{sw: iso7816.SwReferencedDataNotFound}
	failedRead := errors.New("retired public object read failed")
	for _, test := range []struct {
		name             string
		standard, mirror publicObjectReply
		continued        *publicObjectReply
		wantKey          bool
		wantError        error
	}{
		{name: "standard only", standard: stored, mirror: absent, wantKey: true},
		{name: "mirror only", standard: absent, mirror: stored, wantKey: true},
		{name: "mirror only after direct file not found", standard: missingFile, mirror: stored, wantKey: true},
		{name: "both copies", standard: stored, mirror: stored, wantKey: true},
		{name: "no copies", standard: absent, mirror: absent},
		{name: "conflicting keys", standard: stored, mirror: conflict, wantError: piv.ErrPublicKeyConflict},
		{name: "malformed standard", standard: publicObjectReply{data: []byte{0x53, 0x02, 0x7F}, sw: iso7816.SwSuccess}, mirror: stored, wantError: piv.ErrMalformedPublicObject},
		{name: "unreadable mirror", standard: stored, mirror: publicObjectReply{err: failedRead}, wantError: failedRead},
		{name: "continued wrong data", standard: publicObjectReply{sw: 0x6101}, mirror: stored, continued: &absent, wantError: iso7816.StatusError(iso7816.SwWrongData)},
		{name: "continued file not found", standard: publicObjectReply{sw: 0x6101}, mirror: stored, continued: &missingFile, wantError: iso7816.StatusError(iso7816.SwFileNotFound)},
		{name: "continued reference not found", standard: publicObjectReply{sw: 0x6101}, mirror: stored, continued: &missingReference, wantError: iso7816.StatusError(iso7816.SwReferencedDataNotFound)},
		{name: "wrong data from transport", standard: stored, mirror: publicObjectReply{err: iso7816.StatusError(iso7816.SwWrongData)}, wantError: iso7816.StatusError(iso7816.SwWrongData)},
	} {
		t.Run(test.name, func(t *testing.T) {
			session, card := retiredSlotPublicSession(t, test.standard, test.mirror, test.continued)
			adapter := NewAdapter()
			description, err := adapter.DescribeSlot(session, slot)
			if err != nil {
				t.Fatal(err)
			}
			wantReads := 2
			if test.continued != nil {
				wantReads++
			}
			commands := card.TransmittedCommands
			if len(commands) != wantReads || !isReadObject(commands[0], 0x5FC10E) || !isReadObject(commands[wantReads-1], 0xFFF327) {
				t.Fatal("retired public inspection did not read the standard and mapped mirror once")
			}
			public, err := adapter.ReadPublicKey(session, slot)
			if test.wantError != nil {
				if !errors.Is(err, test.wantError) || errors.Is(err, piv.ErrPublicKeyNotFound) || !errors.Is(description.PublicKeyError, test.wantError) ||
					description.PublicKey != nil || description.KeyState != adapters.SlotStateError || public != nil {
					t.Fatalf("unreliable retired slot evidence: public key error %v, description error %v", err, description.PublicKeyError)
				}
				return
			}
			if description.KeyState != adapters.SlotStateUnknown || description.KeyUnknownReason != adapters.KeyUnknownReasonUnobservable || description.KeyPresent {
				t.Fatal("retired public storage changed private key observability")
			}
			if test.wantKey {
				if err != nil || !piv.PublicKeysEqual(public, key.Public()) || !piv.PublicKeysEqual(description.PublicKey, key.Public()) {
					t.Fatalf("retired public key unavailable: %v", err)
				}
			} else if !errors.Is(err, piv.ErrPublicKeyNotFound) || public != nil {
				t.Fatalf("missing retired public key returned %v", err)
			}
		})
	}
}

func TestStrictFusionPublicInspectionNormalizesMappedRSAObjects(t *testing.T) {
	legacy := newFusionRSATestObject(t, 2048)
	for _, slot := range []piv.Slot{piv.SlotKeyManagement, 0x83} {
		t.Run(slot.String(), func(t *testing.T) {
			target, err := fusionSlotForSlot(slot)
			if err != nil {
				t.Fatal(err)
			}
			card := emulator.NewCard()
			card.SetSuccessResponse(0xCB, legacy.short)
			for _, tag := range []uint{target.standardTag, target.mirrorTag} {
				raw, description, err := target.inspectPublicObject(piv.NewClient(card), tag, "inspect Fusion public object")
				if err != nil || !bytes.Equal(raw, legacy.short) {
					t.Fatalf("strict inspection changed the raw object %06X: %v", tag, err)
				}
				if description.PublicKeyError != nil || !piv.PublicKeysEqual(description.PublicKey, legacy.public) {
					t.Fatalf("strict inspection rejected the short RSA object %06X: %v", tag, description.PublicKeyError)
				}
			}
			card.TransmittedCommands = nil
			for _, tag := range []uint{target.generationTag, safeNetCHUIDAlias, 0xFFF310} {
				raw, description, err := target.inspectPublicObject(piv.NewClient(card), tag, "inspect unmapped object")
				if err == nil || raw != nil || description.PublicKey != nil || description.KeyState != adapters.SlotStateError {
					t.Fatalf("strict inspection did not reject unmapped object %06X: %v", tag, err)
				}
			}
			if len(card.TransmittedCommands) != 0 {
				t.Fatal("strict inspection sent a command for an unmapped object")
			}
		})
	}
}

func TestFusionRetiredSlotCertificateFallback(t *testing.T) {
	const slot = piv.Slot(0x83)
	der := mustCreateSafeNetTestCertificate(t)
	certificate := publicObjectReply{data: buildCertificateObject(der), sw: iso7816.SwSuccess}
	absent := publicObjectReply{sw: iso7816.SwWrongData}
	for _, standard := range []bool{true, false} {
		standardReply, mirrorReply, source := absent, certificate, adapters.CertificateSourceMirror
		if standard {
			standardReply, mirrorReply, source = certificate, absent, adapters.CertificateSourceStandard
		}
		session, card := retiredSlotPublicSession(t, standardReply, mirrorReply, nil)
		adapter := NewAdapter()
		got, err := adapter.ReadCertificate(session, slot)
		if err != nil || !bytes.Equal(got, der) || len(card.TransmittedCommands) != 2 {
			t.Fatalf("retired certificate read from %s: %v", source, err)
		}
		description, err := adapter.DescribeSlot(session, slot)
		if err != nil || description.CertSource != source {
			t.Fatalf("retired certificate source = %s, want %s: %v", description.CertSource, source, err)
		}
	}
	transportErr := errors.New("mirror transport interrupted")
	for _, test := range []struct {
		mirror publicObjectReply
		want   error
	}{
		{retiredSlotPublicReply(t, generateRetiredSlotTestKey(t)), piv.ErrPublicKeyConflict},
		{publicObjectReply{err: transportErr}, transportErr},
		{publicObjectReply{data: []byte{0x53, 0x02, 0x7F}, sw: iso7816.SwSuccess}, piv.ErrMalformedPublicObject},
	} {
		session, _ := retiredSlotPublicSession(t, certificate, test.mirror, nil)
		if got, err := NewAdapter().ReadCertificate(session, slot); got != nil || !errors.Is(err, test.want) {
			t.Fatalf("retired certificate lookup discarded mirror failure %v: %v", test.want, err)
		}
	}
}

func TestNonFusionRetiredPublicReadUsesOnlyStandardObject(t *testing.T) {
	key := generateRetiredSlotTestKey(t)
	legacy := newFusionRSATestObject(t, 2048)
	for _, test := range []struct {
		name     string
		standard publicObjectReply
		wantErr  error
	}{
		{name: "canonical", standard: retiredSlotPublicReply(t, key)},
		{name: "short RSA", standard: publicObjectReply{data: legacy.short, sw: iso7816.SwSuccess}, wantErr: piv.ErrMalformedPublicObject},
	} {
		t.Run(test.name, func(t *testing.T) {
			session, card := retiredSlotPublicSession(t, test.standard, publicObjectReply{err: errors.New("unexpected mirror read")}, nil)
			session.ReaderName = "SafeNet eToken 5110"
			adapter := NewAdapter()
			public, err := adapter.ReadPublicKey(session, 0x83)
			if !errors.Is(err, test.wantErr) || len(card.TransmittedCommands) != 1 {
				t.Fatalf("non-Fusion retired public read = %v, want %v", err, test.wantErr)
			}
			if test.wantErr == nil && !piv.PublicKeysEqual(public, key.Public()) || test.wantErr != nil && public != nil {
				t.Fatal("non-Fusion retired public read returned an unexpected key")
			}
			if adapter.SupportsRetiredSlots(session) || adapter.SupportsRetiredSlots(nil) {
				t.Fatal("non-Fusion session qualified for retired-slot lifecycle")
			}
		})
	}
}

func TestFusionSlotStatus(t *testing.T) {
	for _, test := range []struct {
		name     string
		slot     piv.Slot
		metadata []byte
		version  string
		want     adapters.SlotState
	}{
		{"empty primary slot", piv.SlotKeyManagement, []byte{0x83, 1, 0x9D, 0x8A, 1, 3, 0x80, 1, 0xFF, 0x9D, 1, 0}, "v4.00", adapters.SlotStateAbsent},
		{"empty retired slot", 0x83, []byte{0x83, 1, 0x83, 0x8A, 1, 3, 0x80, 1, 0xFF, 0x9D, 1, 0}, "v4.00", adapters.SlotStateAbsent},
		{"imported retired container", 0x95, []byte{0x83, 1, 0x95, 0x8A, 1, 5, 0x80, 1, piv.AlgECCP384, 0x9D, 1, 0xAA}, "v4.00", adapters.SlotStatePresent},
		{"occupied without public generation state", 0x82, []byte{0x83, 1, 0x82, 0x8A, 1, 5, 0x80, 1, piv.AlgECCP256, 0x9D, 1, 0}, "v4.00", adapters.SlotStatePresent},
		{"wrong slot reference", 0x82, []byte{0x83, 1, 0x83, 0x8A, 1, 3, 0x80, 1, 0xFF, 0x9D, 1, 0}, "v4.00", adapters.SlotStateUnknown},
		{"conflicting occupied fields", 0x82, []byte{0x83, 1, 0x82, 0x8A, 1, 5, 0x80, 1, 0xFF, 0x9D, 1, 0}, "v4.00", adapters.SlotStateUnknown},
		{"malformed metadata", 0x82, []byte{0x83, 1, 0x82, 0x8A, 1, 3, 0x80, 1, 0xFF, 0x9D, 1}, "v4.00", adapters.SlotStateUnknown},
		{"wrong applet version", 0x82, nil, "v4.01", adapters.SlotStateUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.RegisterPrefixHandler(adminVersionCommand().Bytes(), func(*emulator.Card, []byte) ([]byte, error) {
				return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0xDF30, []byte(test.version))), nil
			})
			target, err := fusionSlotForSlot(test.slot)
			if err != nil {
				t.Fatal(err)
			}
			metadata := &iso7816.Command{Cla: 0x81, Ins: 0xCB, P1: 0x3F, P2: 0xFF, Data: iso7816.EncodeTLV(0x4D, iso7816.EncodeTag(target.generationTag)), Le: 256}
			card.RegisterPrefixHandler(metadata.Bytes(), func(*emulator.Card, []byte) ([]byte, error) {
				return emulator.BuildSuccessResponse(test.metadata), nil
			})
			session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(fusionImportTestReader))
			adapter := NewAdapter()
			if !adapter.SupportsRetiredSlots(session) {
				t.Fatal("Fusion reader did not qualify for retired-slot lifecycle")
			}
			got, err := adapter.FusionSlotStatus(session, test.slot)
			if got != test.want || (err != nil) != (test.want == adapters.SlotStateUnknown) {
				t.Fatalf("FusionSlotStatus(%s) = %s, %v, want %s", test.slot, got, err, test.want)
			}
			wantCommands := 4
			if test.version != "v4.00" {
				wantCommands--
			}
			if len(card.TransmittedCommands) != wantCommands || card.InTransaction {
				t.Fatal("Fusion slot status did not finish its read transaction")
			}
			for _, raw := range card.TransmittedCommands {
				if raw[1] != 0xA4 && raw[1] != 0xCB {
					t.Fatal("Fusion slot status attempted a non-read command")
				}
			}
		})
	}
}

func generateRetiredSlotTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func retiredSlotPublicReply(t *testing.T, key *ecdsa.PrivateKey) publicObjectReply {
	t.Helper()
	data, err := encodePublicMirror(piv.AlgECCP256, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return publicObjectReply{data: data, sw: iso7816.SwSuccess}
}

func retiredSlotPublicSession(t *testing.T, standard, mirror publicObjectReply, continued *publicObjectReply) (*adapters.Session, *emulator.Card) {
	t.Helper()
	card := emulator.NewCard()
	respond := func(reply publicObjectReply) emulator.HandlerFunc {
		return func(*emulator.Card, []byte) ([]byte, error) {
			if reply.err != nil {
				return nil, reply.err
			}
			return emulator.BuildResponse(reply.data, reply.sw), nil
		}
	}
	card.RegisterHandler(func(raw []byte) bool { return isReadObject(raw, 0x5FC10E) }, respond(standard))
	card.RegisterHandler(func(raw []byte) bool { return isReadObject(raw, 0xFFF327) }, respond(mirror))
	if continued != nil {
		card.RegisterINSHandler(0xC0, respond(*continued))
	}
	return adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(fusionImportTestReader)), card
}
