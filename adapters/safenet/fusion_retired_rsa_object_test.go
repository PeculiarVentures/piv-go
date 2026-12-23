package safenet

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func testFusionRetiredRSAObjects(t *testing.T, object, other fusionRSATestObject) {
	algorithm, err := piv.PublicKeyAlgorithm(object.public)
	if err != nil {
		t.Fatal(err)
	}
	for _, slot := range []piv.Slot{0x82, 0x83, 0x95} {
		t.Run(slot.String(), func(t *testing.T) {
			target, err := fusionSlotForSlot(slot)
			if err != nil {
				t.Fatal(err)
			}
			testFusionRetiredRSACopies(t, target, algorithm, object, other)
			testFusionRetiredRSAMalformed(t, target, algorithm, object)
			t.Run("managed certificate", func(t *testing.T) {
				state := map[uint][]byte{target.standardTag: object.short}
				var fail uint
				card, _, writes := safeNetCertificateMutationCard(t, state, &fail)
				a := NewAdapter()
				if err := a.PutCertificate(retiredCertificateTestSession(card), slot, object.certDER); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(state[target.mirrorTag], object.canonical) || !slices.Equal(*writes, []uint{target.mirrorTag, target.standardTag}) {
					t.Fatalf("migration of vendor RSA template: writes = %X", *writes)
				}
				enqueueManagementAuthenticate(card)
				if err := a.DeleteCertificate(retiredCertificateTestSession(card), slot); err != nil {
					t.Fatal(err)
				}
				if key, err := a.ReadPublicKey(retiredCertificateTestSession(card), slot); err != nil || !piv.PublicKeysEqual(key, object.public) {
					t.Fatalf("RSA public key after certificate removal: %v", err)
				}
				if !slices.Equal(*writes, []uint{target.mirrorTag, target.standardTag, target.standardTag}) {
					t.Fatalf("writes = %X", *writes)
				}
			})
		})
	}
}

func testFusionRetiredRSACopies(t *testing.T, target fusionSlot, algorithm byte, object, other fusionRSATestObject) {
	for _, tc := range []struct {
		name         string
		standard     []byte
		mirror       []byte
		wantConflict bool
		remove       func(*Adapter, *adapters.Session, piv.Slot) (adapters.KeyDeletionResult, error)
	}{
		{name: "standard only", standard: object.short, remove: (*Adapter).DeleteKeyWithResult},
		{name: "mirror only", mirror: object.short, remove: (*Adapter).ResetSlotWithResult},
		{name: "both copies", standard: object.short, mirror: object.short, remove: (*Adapter).DeleteKeyWithResult},
		{name: "conflicting copies", standard: object.short, mirror: other.short, wantConflict: true, remove: (*Adapter).ResetSlotWithResult},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := make(map[uint][]byte)
			if tc.standard != nil {
				objects[target.standardTag] = tc.standard
			}
			if tc.mirror != nil {
				objects[target.mirrorTag] = tc.mirror
			}
			session, card := fusionRetiredRSASession(target, algorithm, objects)
			adapter := NewAdapter()
			slot := target.slot
			description, err := adapter.DescribeSlot(session, slot)
			if err != nil {
				t.Fatal(err)
			}
			key, keyErr := adapter.ReadPublicKey(session, slot)
			cert, certErr := adapter.ReadCertificate(session, slot)
			if tc.wantConflict {
				if description.KeyState != adapters.SlotStateError || description.PublicKey != nil ||
					!errors.Is(description.PublicKeyError, piv.ErrPublicKeyConflict) || key != nil ||
					!errors.Is(keyErr, piv.ErrPublicKeyConflict) || cert != nil || !errors.Is(certErr, piv.ErrPublicKeyConflict) {
					t.Fatalf("conflicting copies returned key error %v and certificate error %v", keyErr, certErr)
				}
			} else {
				if description.PublicKeyError != nil || description.KeyState != adapters.SlotStateUnknown || description.KeyPresent ||
					description.KeyUnknownReason != adapters.KeyUnknownReasonUnobservable || description.CertState != adapters.SlotStateAbsent ||
					description.PublicKeySource != adapters.PublicKeySourceStoredTemplate || description.PublicKeyRecovered ||
					description.KeyAlgorithm != fmt.Sprintf("rsa%d", object.public.N.BitLen()) || !piv.PublicKeysEqual(description.PublicKey, object.public) {
					t.Fatalf("unexpected retired key description: state %s, algorithm %s, error %v", description.KeyState, description.KeyAlgorithm, description.PublicKeyError)
				}
				if keyErr != nil || !piv.PublicKeysEqual(key, object.public) || cert != nil || !iso7816.IsStatus(certErr, iso7816.SwFileNotFound) {
					t.Fatalf("retired RSA template returned key error %v and certificate error %v", keyErr, certErr)
				}
			}
			plan, err := adapter.PlanKeyDeletion(session, slot)
			if err != nil || !plan.Needed() || plan.Strategy != adapters.KeyDeletionVendorReset || plan.PrivateKeyState != adapters.SlotStateUnknown {
				t.Fatalf("retired deletion plan = %+v, %v", plan, err)
			}
			var publicClears []uint
			for _, tag := range []uint{target.standardTag, target.mirrorTag} {
				if data, ok := objects[tag]; ok {
					if raw, err := session.Client.GetData(tag); err != nil || !bytes.Equal(raw, data) {
						t.Fatalf("raw object %06X changed after inspection: %v", tag, err)
					}
					publicClears = append(publicClears, tag)
				}
			}
			requireNoSafeNetCertificateWrite(t, card)
			result, err := tc.remove(adapter, session, slot)
			if err != nil || result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
				t.Fatalf("retired key removal = %+v, %v", result, err)
			}
			requireFusionRetiredRSAClears(t, card, publicClears, target.generationTag)
			if key, err := adapter.ReadPublicKey(session, slot); key != nil || !errors.Is(err, piv.ErrPublicKeyNotFound) {
				t.Fatalf("retired public key after removal = %v", err)
			}
		})
	}
}

func testFusionRetiredRSAMalformed(t *testing.T, target fusionSlot, algorithm byte, object fusionRSATestObject) {
	for _, copy := range []struct {
		name string
		tag  uint
	}{{"standard", target.standardTag}, {"mirror", target.mirrorTag}} {
		for _, variant := range fusionRSAMalformedVariants(object) {
			t.Run(copy.name+"/"+variant.name, func(t *testing.T) {
				objects := map[uint][]byte{target.standardTag: object.short, target.mirrorTag: object.short}
				objects[copy.tag] = variant.data
				session, card := fusionRetiredRSASession(target, algorithm, objects)
				adapter := NewAdapter()
				slot := target.slot
				wantErr := piv.ErrMalformedPublicObject
				description, err := adapter.DescribeSlot(session, slot)
				if err != nil || description.KeyState != adapters.SlotStateError || description.PublicKey != nil || !errors.Is(description.PublicKeyError, wantErr) {
					t.Fatalf("malformed retired object description: state %s, error %v, public key error %v", description.KeyState, err, description.PublicKeyError)
				}
				if key, err := adapter.ReadPublicKey(session, slot); key != nil || !errors.Is(err, wantErr) {
					t.Fatalf("malformed retired public key read = %v", err)
				}
				if plan, err := adapter.PlanKeyDeletion(session, slot); plan.Needed() || !errors.Is(err, wantErr) {
					t.Fatalf("malformed retired deletion plan = %+v, %v", plan, err)
				}
				for _, remove := range []func(*adapters.Session, piv.Slot) (adapters.KeyDeletionResult, error){adapter.DeleteKeyWithResult, adapter.ResetSlotWithResult} {
					result, err := remove(session, slot)
					var operation *piv.OperationError
					if result.Changed() || !errors.Is(err, wantErr) || !errors.As(err, &operation) || operation.Outcome != piv.NotSent {
						t.Fatalf("malformed retired key removal = %+v, %v", result, err)
					}
				}
				requireNoSafeNetCertificateWrite(t, card)
			})
		}
	}
}

func fusionRetiredRSASession(target fusionSlot, algorithm byte, objects map[uint][]byte) (*adapters.Session, *emulator.Card) {
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	card.SetResponse(0xCB, nil, iso7816.SwWrongData)
	storage := &safeNetScenarioEmulator{objects: objects}
	card.RegisterHandler(isGetDataCommand, storage.handleGetData)
	card.RegisterHandler(isPutDataCommand, storage.handlePutData)
	card.RegisterPrefixHandler(adminVersionCommand().Bytes(), func(*emulator.Card, []byte) ([]byte, error) {
		return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0xDF30, []byte("v4.00"))), nil
	})
	metadata := iso7816.Command{Cla: 0x81, Ins: 0xCB, P1: 0x3F, P2: 0xFF, Data: iso7816.EncodeTLV(0x4D, iso7816.EncodeTag(target.generationTag)), Le: 256}
	card.RegisterPrefixHandler(metadata.Bytes(), func(*emulator.Card, []byte) ([]byte, error) {
		fields := fusionSlotMetadata{slot: byte(target.slot), status: fusionSlotStatusInstalled, algorithm: algorithm, state: fusionSlotStateImported}
		if bytes.Equal(objects[target.generationTag], iso7816.EncodeTLV(0x7F49, nil)) {
			fields = target.emptyMetadata()
		}
		return emulator.BuildSuccessResponse([]byte{0x83, 1, fields.slot, 0x8A, 1, fields.status, 0x80, 1, fields.algorithm, 0x9D, 1, fields.state}), nil
	})
	enqueueManagementAuthenticate(card)
	session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(fusionRSAReader), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	return session, card
}

func requireFusionRetiredRSAClears(t *testing.T, card *emulator.Card, publicTags []uint, generationTag uint) {
	t.Helper()
	type clear struct {
		tag     uint
		payload []byte
	}
	var want []clear
	for _, tag := range publicTags {
		want = append(want, clear{tag, iso7816.EncodeTLV(0x53, nil)})
	}
	want = append(want, clear{generationTag, iso7816.EncodeTLV(0x7F48, nil)}, clear{generationTag, iso7816.EncodeTLV(0x7F49, nil)})
	var index int
	for _, raw := range card.TransmittedCommands {
		if !isPutDataCommand(raw) {
			continue
		}
		tag, payload, err := decodeSafeNetPutDataCommand(raw)
		if index >= len(want) || err != nil || tag != want[index].tag || !bytes.Equal(payload, want[index].payload) {
			t.Fatalf("unexpected retired clear %d for object %06X: %v", index+1, tag, err)
		}
		index++
	}
	if index != len(want) {
		t.Fatalf("retired removal issued %d clears, want %d", index, len(want))
	}
}
