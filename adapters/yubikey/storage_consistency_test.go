package yubikey

import (
	"bytes"
	"crypto/elliptic"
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
