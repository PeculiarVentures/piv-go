package yubikey

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyInvalidNativePublicFieldNeverFallsBack(t *testing.T) {
	const slot = piv.SlotSignature
	legacy := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t))))
	withoutPublic := encodeSlotMetadataTLV(piv.AlgECCP256, true, nil)
	withPublic := encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t))
	curve := elliptic.P256()
	x, y := curve.ScalarBaseMult([]byte{2})
	differentPoint := internalutil.MustEncodeUncompressedPoint(curve, x, y)
	for _, tc := range []struct {
		name        string
		data        []byte
		cause       string
		unsupported bool
	}{
		{"duplicate public key", slices.Concat(withPublic, iso7816.EncodeTLV(yubiKeyMetadataTagPublicKey, iso7816.EncodeTLV(0x86, differentPoint))), "duplicate metadata tag 0x04", false},
		{"duplicate algorithm", slices.Concat(withoutPublic, iso7816.EncodeTLV(yubiKeyMetadataTagAlgorithm, []byte{piv.AlgECCP384})), "duplicate metadata tag 0x01", false},
		{"explicitly empty", slices.Concat(withoutPublic, iso7816.EncodeTLV(yubiKeyMetadataTagPublicKey, nil)), "empty slot metadata public key", false},
		{"malformed metadata TLV", []byte{0x01}, "TLV missing length", false},
		{"incomplete metadata", iso7816.EncodeTLV(yubiKeyMetadataTagAlgorithm, []byte{piv.AlgECCP256}), "incomplete slot metadata", false},
		{"malformed key", slices.Concat(withoutPublic, iso7816.EncodeTLV(yubiKeyMetadataTagPublicKey, []byte{0x86, 0x41, 0x04})), "parse slot public key", false},
		{"public algorithm mismatch", encodeSlotMetadataTLV(piv.AlgECCP384, true, differentPoint), "metadata public key does not match algorithm", false},
		{"unsupported key encoding", encodeSlotMetadataTLV(piv.AlgECCP256, true, []byte{0x04}), "unsupported EC point length", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xF7, tc.data)
			setYubiKeySlotObjectResponse(t, card, slot, legacy)
			a, s := NewAdapter(), newYubiKeyPolicySession(card)
			key, err := a.ReadPublicKey(s, slot)
			if key != nil || !errors.Is(err, piv.ErrMalformedPublicObject) || !strings.Contains(err.Error(), tc.cause) ||
				len(card.TransmittedCommands) != 1 || card.TransmittedCommands[0][1] != 0xF7 {
				t.Fatalf("invalid native metadata must stop fallback: key=%v, err=%v, APDUs=%X", key, err, card.TransmittedCommands)
			}
			var unsupported *piv.UnsupportedPublicKeyError
			if errors.As(err, &unsupported) != tc.unsupported {
				t.Fatalf("unexpected unsupported key cause: %v", err)
			}
			d, err := a.DescribeSlot(s, slot)
			if err != nil || d.KeyState != adapters.SlotStateError || d.PublicKeyConsistent || d.Metadata != nil ||
				!errors.Is(d.PublicKeyError, piv.ErrMalformedPublicObject) || !strings.Contains(d.PublicKeyError.Error(), tc.cause) {
				t.Fatalf("invalid native metadata must remain visible in inspection: %+v, err=%v", d, err)
			}
			_, err = a.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
			if !errors.Is(err, piv.ErrMalformedPublicObject) || !strings.Contains(err.Error(), tc.cause) {
				t.Fatalf("invalid native metadata must stop replacement before writes: %v", err)
			}
			requireNoKeyMutation(t, card)
		})
	}
}

func TestYubiKeyReadSlotMetadataPreservesOpaqueAlgorithmContext(t *testing.T) {
	curveKey := bytes.Repeat([]byte{0x42}, 32)
	mldsa87 := bytes.Repeat([]byte{0x42}, 2592)
	for _, tc := range []struct {
		name      string
		algorithm byte
		tag       uint
		raw       []byte
		wantErr   bool
	}{
		{"Ed25519", piv.AlgEd25519, 0x86, curveKey, false},
		{"X25519", piv.AlgX25519, 0x86, curveKey, false},
		{"ML-DSA-87", piv.AlgMLDSA87, 0x87, mldsa87, false},
		{"wrong ML-DSA parameter set", piv.AlgMLDSA65, 0x87, mldsa87, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			fields := encodeSlotMetadataTLV(tc.algorithm, true, nil)
			fields = append(fields, iso7816.EncodeTLV(yubiKeyMetadataTagPublicKey, iso7816.EncodeTLV(tc.tag, tc.raw))...)
			card.SetSuccessResponse(0xF7, fields)
			metadata, err := readSlotMetadata(piv.NewClient(card), piv.SlotSignature)
			if tc.wantErr {
				if !errors.Is(err, piv.ErrMalformedPublicObject) {
					t.Fatalf("wrong parameter set was accepted: %v", err)
				}
				return
			}
			key, ok := metadata.PublicKey.(*piv.OpaquePublicKey)
			if err != nil || !ok || key.Algorithm != tc.algorithm || !bytes.Equal(key.Raw, tc.raw) {
				t.Fatalf("metadata lost public key or algorithm context: %v", err)
			}
		})
	}
}

func TestLegacyStorageCannotBeSelectedByGenericAPDUFailures(t *testing.T) {
	const standaloneTag = 0x5FFF9C
	for _, status := range []uint16{iso7816.SwInsNotSupported, iso7816.SwClaNotSupported} {
		t.Run("GET "+iso7816.StatusError(status).Error(), func(t *testing.T) {
			for _, operation := range []string{"generate", "install certificate", "delete certificate"} {
				t.Run(operation, func(t *testing.T) {
					card := emulator.NewCard()
					card.SetSuccessResponse(0xFD, []byte{4, 3, 7})
					cert := mustCreateYubiKeyTestCertificate(t)
					setYubiKeySlotObjectResponse(t, card, piv.SlotSignature, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, cert)))
					setYubiKeyDataResponse(card, standaloneTag, nil, status)
					a, s := NewAdapter(), newYubiKeyPolicySession(card)
					var err error
					switch operation {
					case "generate":
						_, err = a.GenerateKey(s, piv.SlotSignature, piv.AlgECCP256, 0, 0)
					case "install certificate":
						err = a.PutCertificate(s, piv.SlotSignature, cert)
					case "delete certificate":
						err = a.DeleteCertificate(s, piv.SlotSignature)
					}
					if !iso7816.IsStatus(err, status) {
						t.Fatalf("generic standalone GET failure must stop legacy fallback: %v", err)
					}
					requireNoKeyMutation(t, card)
				})
			}
		})
	}
	for _, status := range []uint16{iso7816.SwInsNotSupported, iso7816.SwClaNotSupported, iso7816.SwReferencedDataNotFound} {
		t.Run("PUT "+iso7816.StatusError(status).Error(), func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xFD, []byte{4, 3, 7})
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			card.SetResponse(0xDB, nil, status)
			enqueueManagementAuth(card)
			_, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(card), piv.SlotSignature, piv.AlgECCP256, 0, 0)
			if !iso7816.IsStatus(err, status) || findCommand(card, 0x47) != nil {
				t.Fatalf("generic standalone PUT failure must stop replacement: %v", err)
			}
			selector := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(standaloneTag))
			for _, raw := range card.TransmittedCommands {
				if raw[1] != 0xDB {
					continue
				}
				cmd, err := iso7816.ParseCommand(raw)
				if err != nil || !bytes.HasPrefix(cmd.Data, selector) {
					t.Fatalf("fallback improperly wrote to the standard object: %X, err=%v", raw, err)
				}
			}
		})
	}
}

func TestYubiKeyReadCertificateDistinguishesAbsentAndMalformedObjects(t *testing.T) {
	for _, tc := range []struct {
		name   string
		object []byte
		absent bool
	}{
		{"empty object", iso7816.EncodeTLV(0x53, nil), true},
		{"legacy template", iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t)))), true},
		{"malformed legacy template", iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, []byte{0x86})), false},
		{"empty certificate payload", iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, nil)), false},
		{"malformed compressed certificate", iso7816.EncodeTLV(0x53, []byte{0x70, 1, 0, 0x71, 1, 1}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			setYubiKeySlotObjectResponse(t, card, piv.SlotSignature, tc.object)
			got, err := NewAdapter().ReadCertificate(newSlotDescriptionSession(card), piv.SlotSignature)
			if got != nil || iso7816.IsStatus(err, iso7816.SwFileNotFound) != tc.absent ||
				errors.Is(err, piv.ErrMalformedPublicObject) == tc.absent || len(card.TransmittedCommands) != 1 {
				t.Fatalf("ReadCertificate = %X, %v. APDUs = %X", got, err, card.TransmittedCommands)
			}
		})
	}
}

func TestYubiKeyApplyKeyDeletionInspectsStandaloneOwnershipOnce(t *testing.T) {
	const slot = piv.SlotSignature
	const standaloneTag = 0x5FFF9C
	standalone, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	card := emulator.NewCard()
	card.SetSuccessResponse(0x03, []byte{5, 7, 4, 0, 0, 0})
	card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
	card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
	setYubiKeyDataResponse(card, standaloneTag, standalone, iso7816.SwSuccess)
	enqueueManagementAuth(card)
	card.SetSuccessResponse(yubiKeyInsMoveKey, nil)
	card.SetSuccessResponse(0xDB, nil)
	a, s := NewAdapter(), newYubiKeyPolicySession(card)
	changed, err := a.ApplyKeyDeletion(s, slot)
	if err != nil || !changed {
		t.Fatalf("apply deletion: changed=%t err=%v", changed, err)
	}
	standaloneReads := 0
	cleared := false
	selector := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(standaloneTag))
	for _, raw := range card.TransmittedCommands {
		if bytes.HasPrefix(raw, yubiKeyGetDataPrefix(standaloneTag)) {
			standaloneReads++
		}
		if raw[1] == 0xDB {
			cmd, err := iso7816.ParseCommand(raw)
			if err != nil {
				t.Fatal(err)
			}
			cleared = cleared || bytes.Equal(cmd.Data, append(append([]byte(nil), selector...), 0x53, 0x00))
		}
	}
	if standaloneReads != 1 || !cleared {
		t.Fatalf("expected one standalone inspection reused during deletion and a clear of the owned copy: reads=%d cleared=%t", standaloneReads, cleared)
	}
}

func TestYubiKeyDeleteKeyWithStaleCertificate(t *testing.T) {
	const slot = piv.SlotSignature
	staleDER := mustCreateYubiKeyTestCertificate(t)
	standard := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, staleDER))
	storage := newCertificateStorage(t, standard, nil)
	storage.SetSuccessResponse(0x03, []byte{5, 7, 4, 0, 0, 0})
	storage.SetSuccessResponse(0xFD, []byte{5, 7, 4})
	storage.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
	storage.SetSuccessResponse(yubiKeyInsMoveKey, nil)
	a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)

	description, err := a.DescribeSlot(s, slot)
	if err != nil || !errors.Is(description.PublicKeyError, piv.ErrPublicKeyConflict) {
		t.Fatalf("expected a stale certificate conflict: %+v, %v", description, err)
	}
	needed, err := a.KeyDeletionNeeded(s, slot)
	if err != nil || !needed {
		t.Fatalf("plan deletion: needed = %t, error = %v", needed, err)
	}
	requireNoKeyMutation(t, storage.Card)

	enqueueManagementAuth(storage.Card)
	changed, err := a.ApplyKeyDeletion(s, slot)
	if err != nil || !changed || !slices.Equal(storage.writes, []uint{piv.ObjectCertDigitalSig}) {
		t.Fatalf("apply deletion: changed = %t, writes = %X, error = %v", changed, storage.writes, err)
	}
}

func TestYubiKeyDeleteKeyStopsWhenMetadataReadFails(t *testing.T) {
	transportErr := errors.New("metadata transport failed")
	for _, tc := range []struct {
		name   string
		status uint16
		want   error
	}{
		{"denied", iso7816.SwSecurityNotSatisfied, iso7816.StatusError(iso7816.SwSecurityNotSatisfied)},
		{"malformed", iso7816.SwSuccess, piv.ErrMalformedPublicObject},
		{"transport", 0, transportErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0x03, []byte{5, 7, 4, 0, 0, 0})
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			card.SetSuccessResponse(0xDB, nil)
			card.SetSuccessResponse(yubiKeyInsMoveKey, nil)
			enqueueManagementAuth(card)
			if tc.status == 0 {
				card.RegisterINSHandler(0xF7, func(_ *emulator.Card, _ []byte) ([]byte, error) {
					return nil, transportErr
				})
			} else {
				card.SetResponse(0xF7, nil, tc.status)
			}
			err := NewAdapter().DeleteKey(newYubiKeyPolicySession(card), piv.SlotSignature)
			if !errors.Is(err, tc.want) {
				t.Errorf("DeleteKey error = %v, want %v", err, tc.want)
			}
			requireNoKeyMutation(t, card)
		})
	}
}

func TestYubiKeyMoveKeyFailureReportsUncertainPrivateState(t *testing.T) {
	transportErr := errors.New("MOVE KEY response lost")
	for _, tc := range []struct {
		name   string
		status uint16
		want   error
	}{
		{"memory failure", 0x6581, iso7816.StatusError(0x6581)},
		{"changed memory warning", 0x6381, iso7816.StatusError(0x6381)},
		{"lost response", 0, transportErr},
		{"definite rejection", iso7816.SwSecurityNotSatisfied, iso7816.StatusError(iso7816.SwSecurityNotSatisfied)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0x03, []byte{5, 7, 4, 0, 0, 0})
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
			enqueueManagementAuth(card)
			if tc.status == 0 {
				card.RegisterINSHandler(yubiKeyInsMoveKey, func(_ *emulator.Card, _ []byte) ([]byte, error) {
					return nil, transportErr
				})
			} else {
				card.SetResponse(yubiKeyInsMoveKey, nil, tc.status)
			}
			changed, err := NewAdapter().ApplyKeyDeletion(newYubiKeyPolicySession(card), piv.SlotSignature)
			var partial *adapters.SlotMutationError
			wantPartial := tc.status != iso7816.SwSecurityNotSatisfied
			if changed || !errors.Is(err, tc.want) || errors.As(err, &partial) != wantPartial {
				t.Fatalf("changed=%t, error=%v, expected partial=%t", changed, err, wantPartial)
			}
			if partial != nil && (partial.Stage != "delete command" || !partial.PrivateKeyMayHaveChanged) {
				t.Fatalf("unexpected partial deletion: %+v", partial)
			}
			if findCommand(card, yubiKeyInsMoveKey) == nil || findCommand(card, 0xDB) != nil {
				t.Fatal("failed MOVE KEY must stop before public-object cleanup")
			}
		})
	}
}

func TestYubiKeyDeleteKeyClearsRemnantWithoutMoveOnOlderFirmware(t *testing.T) {
	const slot = piv.SlotSignature
	card := emulator.NewCard()
	card.SetSuccessResponse(0x03, []byte{5, 4, 3, 0, 0, 0})
	card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
	legacy := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t))))
	setYubiKeySlotObjectResponse(t, card, slot, legacy)
	enqueueManagementAuth(card)

	var writes int
	card.RegisterINSHandler(0xDB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		cmd, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		selector := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(piv.ObjectCertDigitalSig))
		if !bytes.Equal(cmd.Data, append(selector, 0x53, 0x00)) {
			t.Fatalf("unexpected write: %X", raw)
		}
		writes++
		return emulator.BuildSuccessResponse(nil), nil
	})

	err := NewAdapter().DeleteKey(newYubiKeyPolicySession(card), slot)
	if err != nil || writes != 1 || findCommand(card, 0x03) != nil || findCommand(card, yubiKeyInsMoveKey) != nil {
		t.Fatalf("cleanup = %v, writes = %d, APDUs = %X", err, writes, card.TransmittedCommands)
	}
}

func TestYubiKeyDeleteKeyRetainsMoveProbeWhenMetadataUnsupported(t *testing.T) {
	for _, status := range []uint16{iso7816.SwInsNotSupported, iso7816.SwClaNotSupported} {
		t.Run(iso7816.StatusError(status).Error(), func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0x03, []byte{5, 7, 4, 0, 0, 0})
			card.SetResponse(0xF7, nil, status)
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			card.SetSuccessResponse(0xDB, nil)
			card.SetSuccessResponse(yubiKeyInsMoveKey, nil)
			enqueueManagementAuth(card)
			err := NewAdapter().DeleteKey(newYubiKeyPolicySession(card), piv.SlotSignature)
			if err != nil || findCommand(card, yubiKeyInsMoveKey) == nil || findCommand(card, 0xDB) == nil {
				t.Fatalf("legacy delete = %v, APDUs = %X", err, card.TransmittedCommands)
			}
		})
	}
}

func TestYubiKeyDeleteKeyResumesAfterFailedPublicCleanup(t *testing.T) {
	const slot = piv.SlotSignature
	const standaloneTag = 0x5FFF9C
	const standardTag = piv.ObjectCertDigitalSig
	standalone, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		stage string
		tag   uint
	}{
		{"clear slot object", standardTag},
		{"clear standalone public key", standaloneTag},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0x03, []byte{5, 7, 4, 0, 0, 0})
			card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
			standard := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t))))
			objects := map[uint][]byte{standardTag: standard, standaloneTag: standalone}
			for tag := range objects {
				card.RegisterPrefixHandler(yubiKeyGetDataPrefix(tag), func(_ *emulator.Card, _ []byte) ([]byte, error) {
					if data := objects[tag]; data != nil {
						return emulator.BuildSuccessResponse(data), nil
					}
					return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
				})
			}
			moves := 0
			card.RegisterINSHandler(yubiKeyInsMoveKey, func(card *emulator.Card, _ []byte) ([]byte, error) {
				moves++
				card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
				return emulator.BuildSuccessResponse(nil), nil
			})
			var writes []uint
			failed := false
			card.RegisterINSHandler(0xDB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				cmd, err := iso7816.ParseCommand(raw)
				if err != nil {
					return nil, err
				}
				for tag := range objects {
					selector := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(tag))
					if bytes.Equal(cmd.Data, append(selector, 0x53, 0x00)) {
						writes = append(writes, tag)
						if tag == tc.tag && !failed {
							failed = true
							return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil
						}
						delete(objects, tag)
						return emulator.BuildSuccessResponse(nil), nil
					}
				}
				t.Fatalf("unexpected clear: %X", raw)
				return nil, nil
			})
			adapter := NewAdapter()
			enqueueManagementAuth(card)
			changed, err := adapter.ApplyKeyDeletion(newYubiKeyPolicySession(card), slot)
			var partial *adapters.SlotMutationError
			if changed || !errors.As(err, &partial) || partial.Stage != tc.stage || !partial.PrivateKeyMayHaveChanged {
				t.Fatalf("initial delete = %t, %v", changed, err)
			}
			writes = nil
			enqueueManagementAuth(card)
			if tc.tag == standardTag {
				err = adapter.DeleteKey(newYubiKeyPolicySession(card), slot)
				changed = err == nil
			} else {
				changed, err = adapter.ApplyKeyDeletion(newYubiKeyPolicySession(card), slot)
			}
			wantWrites := []uint{standaloneTag}
			if tc.tag == standardTag {
				wantWrites = []uint{standardTag, standaloneTag}
			}
			if err != nil || !changed || moves != 1 || !slices.Equal(writes, wantWrites) || len(objects) != 0 {
				t.Fatalf("retry = %t, %v, moves=%d, writes=%X, remaining=%d", changed, err, moves, writes, len(objects))
			}
			writes = nil
			changed, err = adapter.ApplyKeyDeletion(newYubiKeyPolicySession(card), slot)
			if err != nil || changed || len(writes) != 0 || moves != 1 {
				t.Fatalf("repeat on empty slot = %t, %v, writes=%X, moves=%d", changed, err, writes, moves)
			}
		})
	}
}

func TestYubiKeyDeleteKeyRecoveryRefusesUnrecognizedOrUnreadableData(t *testing.T) {
	const slot = piv.SlotSignature
	const standaloneTag = 0x5FFF9C
	for _, tc := range []struct {
		name, source string
		status       uint16
		want         error
	}{
		{"foreign", "standalone", iso7816.SwSuccess, piv.ErrMalformedPublicObject},
		{"malformed", "standard", iso7816.SwSuccess, piv.ErrMalformedPublicObject},
		{"denied", "standalone", iso7816.SwSecurityNotSatisfied, iso7816.StatusError(iso7816.SwSecurityNotSatisfied)},
	} {
		t.Run(tc.name+" "+tc.source, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
			legacy := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t))))
			if tc.source == "standalone" {
				setYubiKeySlotObjectResponse(t, card, slot, legacy)
				setYubiKeyDataResponse(card, standaloneTag, legacy, tc.status)
			} else {
				broken := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, []byte{0x86}))
				setYubiKeySlotObjectResponse(t, card, slot, broken)
			}
			changed, err := NewAdapter().ApplyKeyDeletion(newYubiKeyPolicySession(card), slot)
			if changed || !errors.Is(err, tc.want) {
				t.Fatalf("delete = %t, %v, want %v", changed, err, tc.want)
			}
			requireNoKeyMutation(t, card)
		})
	}
}

func TestYubiKeyDeletionDoesNotRequireFirmwareReads(t *testing.T) {
	const slot = piv.SlotSignature
	for _, direct := range []bool{false, true} {
		card := emulator.NewCard()
		card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
		card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
		card.SetSuccessResponse(yubiKeyInsMoveKey, nil)
		enqueueManagementAuth(card)
		a, s := NewAdapter(), newYubiKeyPolicySession(card)
		var err error
		if direct {
			err = a.DeleteKey(s, slot)
		} else {
			_, err = a.DeleteKeyWithResult(s, slot)
		}
		if err != nil || findCommand(card, yubiKeyInsMoveKey) == nil ||
			findCommand(card, 0xFD) != nil || findCommand(card, 0x03) != nil {
			t.Fatalf("deletion (direct=%t) = %v, APDUs = %X", direct, err, card.TransmittedCommands)
		}
	}
}

func TestYubiKeyDeletionUsesQualifiedNativeWithoutSlotMetadata(t *testing.T) {
	const slot = piv.SlotSignature
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	card.SetSuccessResponse(0xFD, []byte{5, 7, 4})
	card.SetResponse(0xF7, nil, iso7816.SwInsNotSupported)
	card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
	card.SetSuccessResponse(yubiKeyInsMoveKey, nil)
	a, s := NewAdapter(), newYubiKeyPolicySession(card)
	plan, err := a.PlanKeyDeletion(s, slot)
	if err != nil || plan.Strategy != adapters.KeyDeletionNative || plan.PrivateKeyState != adapters.SlotStateUnknown {
		t.Fatalf("plan = %+v, %v", plan, err)
	}
	requireNoKeyMutation(t, card)
	enqueueManagementAuth(card)
	result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
	if err != nil || result.Strategy != adapters.KeyDeletionNative || result.Outcome != adapters.KeyDeletionPhysical || result.PrivateKeyState != adapters.SlotStateAbsent {
		t.Fatalf("result = %+v, %v", result, err)
	}
	if findCommand(card, yubiKeyInsMoveKey) == nil || findCommand(card, 0x47) != nil || findCommand(card, 0xDB) != nil || findCommand(card, 0x03) != nil {
		t.Fatalf("unexpected command sequence %X", card.TransmittedCommands)
	}
}

func TestYubiKeyAppliesOnlyUnchangedEmptyDeletionPlan(t *testing.T) {
	const slot = piv.SlotSignature
	for _, name := range []string{"still empty", "private key appeared", "public object appeared", "wrong slot"} {
		t.Run(name, func(t *testing.T) {
			storage := newCertificateStorage(t, nil, nil)
			storage.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
			a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)
			plan, err := a.PlanKeyDeletion(s, slot)
			if err != nil || plan.Slot != slot || plan.Strategy != adapters.KeyDeletionNone || plan.PrivateKeyState != adapters.SlotStateAbsent {
				t.Fatalf("plan = %+v, %v", plan, err)
			}
			target := slot
			switch name {
			case "private key appeared":
				storage.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
			case "public object appeared":
				storage.objects[piv.ObjectCertDigitalSig] = iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
			case "wrong slot":
				target = piv.SlotAuthentication
			}
			storage.TransmittedCommands = nil
			for range 2 {
				result, err := a.ApplyPlannedKeyDeletion(newYubiKeyPolicySession(storage.Card), target, plan)
				if name == "still empty" {
					if err != nil || result.Changed() || result.Strategy != adapters.KeyDeletionNone ||
						result.Outcome != adapters.KeyDeletionAlreadyAbsent || result.PrivateKeyState != adapters.SlotStateAbsent {
						t.Fatalf("repeated empty deletion = %+v, %v", result, err)
					}
				} else if !errors.Is(err, adapters.ErrKeyDeletionPlanChanged) || result.Changed() {
					t.Fatalf("changed plan applied: %+v, %v", result, err)
				}
			}
			requireNoKeyMutation(t, storage.Card)
			if target != slot && len(storage.TransmittedCommands) != 0 {
				t.Fatalf("wrong-slot plan sent APDUs %X", storage.TransmittedCommands)
			}
		})
	}
}

func TestYubiKeyExplicitDeletionClearsConflictingLegacyPublicObject(t *testing.T) {
	const slot = piv.SlotSignature
	der := mustCreateYubiKeyTestCertificate(t)
	certKey, err := piv.CertificatePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	templateKey := &fixedScalarP256Key().PublicKey
	if piv.PublicKeysEqual(templateKey, certKey) {
		t.Fatal("test certificate and template have the same public key")
	}
	legacy := iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t)))
	data := iso7816.EncodeTLV(0x53, append(legacy, iso7816.EncodeTLV(0x70, der)...))
	storage := newCertificateStorage(t, data, nil)
	storage.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
	a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)
	plan, err := a.PlanKeyDeletion(s, slot)
	if err != nil || plan.Strategy != adapters.KeyDeletionPublicCleanup {
		t.Fatalf("delete plan = %+v, %v", plan, err)
	}
	requireNoKeyMutation(t, storage.Card)
	enqueueManagementAuth(storage.Card)
	result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
	if err != nil || result.Outcome != adapters.KeyDeletionPublicCleaned || !slices.Equal(storage.writes, []uint{piv.ObjectCertDigitalSig}) {
		t.Fatalf("delete result = %+v, %v, writes = %X", result, err, storage.writes)
	}
	if findCommand(storage.Card, yubiKeyInsMoveKey) != nil || findCommand(storage.Card, 0x47) != nil {
		t.Fatal("public cleanup attempted private deletion or key generation")
	}
	storage.TransmittedCommands = nil
	result, err = a.DeleteKeyWithResult(newYubiKeyPolicySession(storage.Card), slot)
	if err != nil || result.Outcome != adapters.KeyDeletionAlreadyAbsent {
		t.Fatalf("repeated deletion = %+v, %v", result, err)
	}
	requireNoKeyMutation(t, storage.Card)
}

func TestKeyGenerationStopsAtUnqualifiedReadStatuses(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ins       byte
		sw        uint16
		algorithm byte
	}{
		{name: "metadata absence", ins: 0xF7, sw: iso7816.SwReferencedDataNotFound, algorithm: piv.AlgECCP256},
		{name: "metadata unsupported", ins: 0xF7, sw: iso7816.SwInsNotSupported, algorithm: piv.AlgECCP256},
		{name: "standalone absence", ins: 0xCB, sw: iso7816.SwFileNotFound, algorithm: piv.AlgECCP256},
		{name: "legacy standalone storage", ins: 0xCB, sw: iso7816.SwWrongData, algorithm: piv.AlgECCP256},
		{name: "version unsupported", ins: 0xFD, sw: iso7816.SwClaNotSupported, algorithm: piv.AlgECCP384},
	} {
		for _, source := range []string{"continuation", "transport"} {
			t.Run(tc.name+"/"+source, func(t *testing.T) {
				card := emulator.NewCard()
				card.SetSuccessResponse(0xFD, []byte{4, 3, 7})
				card.SetResponse(0xF7, nil, iso7816.SwInsNotSupported)
				card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
				cause := iso7816.StatusError(tc.sw)
				if source == "continuation" {
					card.SetResponse(tc.ins, nil, 0x6101)
					card.SetResponse(0xC0, nil, tc.sw)
				} else {
					cause = fmt.Errorf("read transport: %w", cause)
					card.RegisterINSHandler(tc.ins, func(*emulator.Card, []byte) ([]byte, error) {
						return nil, cause
					})
				}

				_, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(card), piv.SlotSignature, tc.algorithm, 0, 0)
				if !errors.Is(err, cause) {
					t.Fatalf("generate error = %v, want %v", err, cause)
				}
				if _, direct := piv.CommandResponseStatus(err); direct {
					t.Fatalf("unqualified read status reported as direct: %v", err)
				}
				requireNoKeyMutation(t, card)
			})
		}
	}
}

func TestKeyGenerationDoesNotUseLegacyStorageAfterFailedPutContinuation(t *testing.T) {
	card := emulator.NewCard()
	card.SetSuccessResponse(0xFD, []byte{4, 3, 7})
	card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
	card.SetResponse(0xDB, nil, 0x6101)
	card.SetResponse(0xC0, nil, iso7816.SwWrongData)
	enqueueManagementAuth(card)

	_, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(card), piv.SlotSignature, piv.AlgECCP256, 0, 0)
	if !errors.Is(err, iso7816.StatusError(iso7816.SwWrongData)) {
		t.Fatalf("generate error = %v, want continuation wrong data", err)
	}
	if findCommand(card, 0xFD) != nil || findCommand(card, 0x47) != nil {
		t.Fatalf("failed PUT DATA continuation triggered a legacy probe or key generation: %X", card.TransmittedCommands)
	}
	for _, raw := range card.TransmittedCommands {
		if raw[1] == 0xDB && bytes.Contains(raw, []byte{0x5F, 0xC1, 0x0A}) {
			t.Fatalf("failed PUT DATA continuation triggered standard object cleanup: %X", raw)
		}
	}
}
