package yubikey

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func requireNoKeyMutation(t *testing.T, card *emulator.Card) {
	t.Helper()
	for _, ins := range []byte{0xDB, 0x47, InsImportKey, yubiKeyInsMoveKey, 0x87} {
		if command := findCommand(card, ins); command != nil {
			t.Fatalf("preflight sent authentication or mutation APDU %X", command)
		}
	}
}

func TestStandaloneCollisionBlocksSlotMutations(t *testing.T) {
	const slot = piv.SlotSignature
	const standaloneTag = 0x5FFF9C
	certificate := mustCreateYubiKeyTestCertificate(t)
	legacyTemplate := iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t)))
	for _, fixture := range []struct {
		name string
		data []byte
	}{
		{"foreign certificate", iso7816.EncodeTLV(0x70, certificate)},
		{"unmarked template", append(iso7816.EncodeTLV(0x80, []byte{piv.AlgECCP256}), legacyTemplate...)},
		{"incomplete marked record", iso7816.EncodeTLV(0x81, []byte("piv-go:public-key:1"))},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			for _, operation := range []string{"generate", "import", "delete key", "put cert", "delete cert"} {
				t.Run(operation, func(t *testing.T) {
					card := emulator.NewCard()
					card.SetSuccessResponse(0xA4, nil)
					card.SetSuccessResponse(0x03, []byte{5, 7, 4, 0, 0, 0})
					card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
					card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
					setYubiKeyDataResponse(card, standaloneTag, iso7816.EncodeTLV(0x53, fixture.data), iso7816.SwSuccess)
					a, s := NewAdapter(), newYubiKeyPolicySession(card)
					var err error
					switch operation {
					case "generate":
						_, err = a.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
					case "import":
						err = a.ImportKey(s, slot, piv.AlgECCP256, fixedScalarP256Key(), 0, 0)
					case "delete key":
						err = a.DeleteKey(s, slot)
					case "put cert":
						err = a.PutCertificate(s, slot, certificate)
					case "delete cert":
						err = a.DeleteCertificate(s, slot)
					}
					if !errors.Is(err, piv.ErrMalformedPublicObject) {
						t.Fatalf("standalone collision must be a typed error, got %v", err)
					}
					requireNoKeyMutation(t, card)
				})
			}
		})
	}
}

func TestYubiKeyNativeReplacementClearsOwnedCopyBeforePrivateKey(t *testing.T) {
	const slot = piv.SlotSignature
	const standaloneTag = 0x5FFF9C
	card := emulator.NewCard()
	card.RegisterHandler(nil, func(card *emulator.Card, command []byte) ([]byte, error) {
		if !card.InTransaction {
			t.Fatalf("managed command outside card transaction: %X", command)
		}
		return nil, emulator.ErrUnhandled
	})
	enqueueManagementAuth(card)
	point := yubiKeyTestPoint(t)
	owned, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	setYubiKeyDataResponse(card, standaloneTag, owned, iso7816.SwSuccess)
	card.EnqueueResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
	card.EnqueueResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, point), iso7816.SwSuccess)
	card.SetSuccessResponse(0x47, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
	card.SetSuccessResponse(0xDB, nil)
	if _, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(card), slot, piv.AlgECCP256, 0, 0); err != nil {
		t.Fatal(err)
	}
	if card.InTransaction {
		t.Fatal("managed key generation left the card transaction open")
	}
	standaloneSelector := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(standaloneTag))
	cleared := false
	for _, raw := range card.TransmittedCommands {
		cmd, err := iso7816.ParseCommand(raw)
		if err != nil {
			t.Fatal(err)
		}
		if cmd.Ins == 0x47 && !cleared {
			t.Fatal("private key was replaced before the old standalone copy was cleared")
		}
		if cmd.Ins == 0xDB && bytes.HasPrefix(cmd.Data, standaloneSelector) {
			if cleared || !bytes.Equal(cmd.Data[len(standaloneSelector):], iso7816.EncodeTLV(0x53, nil)) {
				t.Fatalf("native replacement must only clear the owned record, got %X", raw)
			}
			cleared = true
		}
	}
}

func TestYubiKeyReplacementRechecksPreviouslyAlgorithmOnlyMetadata(t *testing.T) {
	const slot = piv.SlotSignature
	key := fixedScalarP256Key()
	point := yubiKeyTestPoint(t)
	x, y := key.Curve.ScalarBaseMult([]byte{2})
	differentPoint := internalutil.MustEncodeUncompressedPoint(key.Curve, x, y)
	for _, operation := range []string{"generate", "import"} {
		for _, tc := range []struct {
			name         string
			metadata     []byte
			status       uint16
			wantErr      error
			wantFallback bool
		}{
			{"matching key", encodeSlotMetadataTLV(piv.AlgECCP256, true, point), iso7816.SwSuccess, nil, false},
			{"different key", encodeSlotMetadataTLV(piv.AlgECCP256, true, differentPoint), iso7816.SwSuccess, piv.ErrPublicKeyConflict, false},
			{"algorithm only", encodeSlotMetadataTLV(piv.AlgECCP256, true, nil), iso7816.SwSuccess, nil, true},
			{"different algorithm only", encodeSlotMetadataTLV(piv.AlgECCP384, true, nil), iso7816.SwSuccess, piv.ErrPublicKeyConflict, false},
			{"metadata read rejected", nil, iso7816.SwSecurityNotSatisfied, iso7816.StatusError(iso7816.SwSecurityNotSatisfied), false},
		} {
			t.Run(operation+"/"+tc.name, func(t *testing.T) {
				storage := newCertificateStorage(t, nil, nil)
				storage.EnqueueResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, nil), iso7816.SwSuccess)
				storage.EnqueueResponse(0xF7, tc.metadata, tc.status)
				storage.SetSuccessResponse(0x47, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
				storage.SetSuccessResponse(InsImportKey, nil)
				enqueueManagementAuth(storage.Card)
				a, s := NewAdapter(), newYubiKeyPolicySession(storage.Card)
				var err error
				switch operation {
				case "generate":
					_, err = a.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
				case "import":
					err = a.ImportKey(s, slot, piv.AlgECCP256, key, 0, 0)
				}
				var partial *adapters.SlotMutationError
				if !errors.Is(err, tc.wantErr) || errors.As(err, &partial) != (tc.wantErr != nil) {
					t.Fatalf("replacement error = %v, want %v", err, tc.wantErr)
				}
				if partial != nil && (partial.Stage != "persist public key" || !partial.PrivateKeyMayHaveChanged) {
					t.Fatalf("unexpected partial replacement: %+v", partial)
				}

				var metadataReads int
				replaced := false
				for _, raw := range storage.TransmittedCommands {
					switch raw[1] {
					case 0x47, InsImportKey:
						replaced = true
					case 0xF7:
						if replaced != (metadataReads == 1) {
							t.Fatalf("metadata read at wrong stage: %X", raw)
						}
						metadataReads++
					}
				}
				if !replaced || metadataReads != 2 {
					t.Fatalf("expected a metadata read before and after replacement, got %d", metadataReads)
				}
				wantWrites := []uint{signatureStandaloneTag, piv.ObjectCertDigitalSig}
				if tc.wantFallback {
					wantWrites = append(wantWrites, signatureStandaloneTag)
					stored, err := piv.ParseManagedPublicKeyObject(storage.objects[signatureStandaloneTag])
					if err != nil || !piv.PublicKeysEqual(stored, &key.PublicKey) {
						t.Fatalf("fallback did not store the new key: %v", err)
					}
				}
				if !slices.Equal(storage.writes, wantWrites) {
					t.Fatalf("writes = %X, want %X", storage.writes, wantWrites)
				}
			})
		}
	}
}

func TestYubiKeyAlgorithmOnlyMetadataStillRequiresFallbackStorage(t *testing.T) {
	storage := newCertificateStorage(t, nil, nil)
	storage.readError[signatureStandaloneTag] = iso7816.SwWrongData
	storage.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, nil))
	storage.SetSuccessResponse(0xFD, []byte{5, 4, 3})
	_, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(storage.Card), piv.SlotSignature, piv.AlgECCP256, 0, 0)
	if !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("unavailable fallback must stop replacement: %v", err)
	}
	requireNoKeyMutation(t, storage.Card)
}

func TestYubiKeyDeleteKeyHandlesUnavailableStandaloneStorage(t *testing.T) {
	const slot = piv.SlotSignature
	for _, status := range []uint16{iso7816.SwFileNotFound, iso7816.SwWrongData, iso7816.SwSecurityNotSatisfied} {
		t.Run(iso7816.StatusError(status).Error(), func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.SetSuccessResponse(0x03, []byte{5, 7, 4, 0, 0, 0})
			card.SetResponse(0xCB, nil, status)
			card.RegisterPrefixHandler(yubiKeyGetDataPrefix(piv.ObjectCertDigitalSig), func(_ *emulator.Card, _ []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
			})
			enqueueManagementAuth(card)
			card.SetSuccessResponse(yubiKeyInsMoveKey, nil)
			standardSelector := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(piv.ObjectCertDigitalSig))
			card.RegisterINSHandler(0xDB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				cmd, err := iso7816.ParseCommand(raw)
				if err != nil {
					return nil, err
				}
				if !bytes.HasPrefix(cmd.Data, standardSelector) {
					t.Fatalf("unexpected write to unavailable standalone storage: %X", raw)
				}
				return emulator.BuildSuccessResponse(nil), nil
			})
			err := NewAdapter().DeleteKey(newYubiKeyPolicySession(card), slot)
			if status == iso7816.SwSecurityNotSatisfied {
				if !iso7816.IsStatus(err, status) {
					t.Fatalf("authorization failure must survive preflight, got %v", err)
				}
				requireNoKeyMutation(t, card)
				return
			}
			if err != nil || findCommand(card, yubiKeyInsMoveKey) == nil || findCommand(card, 0xDB) == nil {
				t.Fatalf("native-only delete must remove the private key and standard object: %v", err)
			}
		})
	}
}

func TestYubiKeyCertificateInstallRejectsIncompatibleNativeState(t *testing.T) {
	der := mustCreateYubiKeyTestCertificate(t)
	for _, fixture := range []struct {
		name string
		data []byte
		sw   uint16
		want error
	}{
		{"empty private slot", nil, iso7816.SwReferencedDataNotFound, piv.ErrPublicKeyNotFound},
		{"different algorithm without public data", encodeSlotMetadataTLV(piv.AlgECCP384, false, nil), iso7816.SwSuccess, adapters.ErrCertificateKeyUnavailable},
		{"unsupported native algorithm without public data", encodeSlotMetadataTLV(0x15, false, nil), iso7816.SwSuccess, adapters.ErrCertificateKeyUnavailable},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetResponse(0xF7, fixture.data, fixture.sw)
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			err := NewAdapter().PutCertificate(newYubiKeyPolicySession(card), piv.SlotSignature, der)
			if !errors.Is(err, fixture.want) {
				t.Fatalf("expected %v, got %v", fixture.want, err)
			}
			requireNoKeyMutation(t, card)
		})
	}
}

func TestYubiKeyStandaloneObjectCannotProvideCertificateEvidence(t *testing.T) {
	card := emulator.NewCard()
	card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
	certificate := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
	setYubiKeyDataResponse(card, 0x5FFF9C, certificate, iso7816.SwSuccess)
	d, err := NewAdapter().DescribeSlot(newSlotDescriptionSession(card), piv.SlotSignature)
	if err != nil || d.CertState != adapters.SlotStateAbsent || d.CertError != nil || len(d.CertRaw) != 0 || len(d.CertDER) != 0 ||
		d.PublicKey != nil || !errors.Is(d.PublicKeyError, piv.ErrMalformedPublicObject) {
		t.Fatalf("the unrelated standalone object must not affect certificate state: %+v, err=%v", d, err)
	}
}

func TestYubiKeyCertificateMutationInspectsOnce(t *testing.T) {
	const slot = piv.SlotSignature
	der := mustCreateYubiKeyTestCertificate(t)
	key, err := parseTestCertificatePublicKey(t, der)
	if err != nil {
		t.Fatal(err)
	}
	card := emulator.NewCard()
	card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
	point := internalutil.MustEncodeUncompressedPoint(key.Curve, key.X, key.Y)
	card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, false, point))
	enqueueManagementAuth(card)
	card.SetSuccessResponse(0xDB, nil)
	a, s := NewAdapter(), newYubiKeyPolicySession(card)
	needed, err := a.CertificateChangeNeeded(s, slot, der)
	if err != nil || !needed {
		t.Fatalf("preview: needed=%t err=%v", needed, err)
	}
	requireNoKeyMutation(t, card)
	card.TransmittedCommands = nil
	changed, err := a.ApplyCertificateChange(s, slot, der)
	if err != nil || !changed {
		t.Fatalf("apply: changed=%t err=%v", changed, err)
	}
	var metadataReads, standardReads, standaloneReads int
	standardTag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		t.Fatal(err)
	}
	const standaloneTag = 0x5FFF9C
	standaloneSelector := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(standaloneTag))
	for _, command := range card.TransmittedCommands {
		switch {
		case command[1] == 0xF7:
			metadataReads++
		case bytes.HasPrefix(command, yubiKeyGetDataPrefix(standardTag)):
			standardReads++
		case bytes.HasPrefix(command, yubiKeyGetDataPrefix(standaloneTag)):
			standaloneReads++
		case command[1] == 0xDB:
			cmd, err := iso7816.ParseCommand(command)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.HasPrefix(cmd.Data, standaloneSelector) {
				t.Fatalf("native key must not be duplicated in standalone storage: %X", command)
			}
		}
	}
	if metadataReads != 1 || standardReads != 1 || standaloneReads != 1 {
		t.Fatalf("certificate mutation reads: metadata=%d standard=%d standalone=%d", metadataReads, standardReads, standaloneReads)
	}
}

func TestYubiKeyReadPublicKeyDistinguishesNativeAbsenceFromStaleCopies(t *testing.T) {
	const slot = piv.SlotSignature
	owned, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	der := mustCreateYubiKeyTestCertificate(t)
	for _, tc := range []struct {
		name string
		tag  uint
		data []byte
	}{
		{name: "clean empty slot"},
		{"stale certificate", piv.ObjectCertDigitalSig, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, der))},
		{"stale standalone key", 0x5FFF9C, owned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
			if tc.data != nil {
				setYubiKeyDataResponse(card, tc.tag, tc.data, iso7816.SwSuccess)
			}
			key, err := NewAdapter().ReadPublicKey(newSlotDescriptionSession(card), slot)
			if key != nil || len(card.TransmittedCommands) != 3 {
				t.Fatalf("expected one metadata and two object reads without returning an old key: key=%v APDUs=%X", key, card.TransmittedCommands)
			}
			if tc.data == nil {
				if !errors.Is(err, piv.ErrPublicKeyNotFound) || !iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) {
					t.Fatalf("clean empty slot must preserve key-not-found error and native status: %v", err)
				}
				return
			}
			if !errors.Is(err, piv.ErrPublicKeyConflict) || errors.Is(err, piv.ErrPublicKeyNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) {
				t.Fatalf("stale key or certificate must surface a conflict without not-found: %v", err)
			}
		})
	}
}

func TestYubiKeyAttestationPublicKeyResolution(t *testing.T) {
	t.Run("native metadata", func(t *testing.T) {
		card := emulator.NewCard()
		card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
		setYubiKeyDataResponse(card, yubiKeyObjectAttestation, nil, iso7816.SwFileNotFound)
		publicKey, err := NewAdapter().ReadPublicKey(newSlotDescriptionSession(card), SlotAttestation)
		if err != nil || !piv.PublicKeysEqual(publicKey, &fixedScalarP256Key().PublicKey) ||
			len(card.TransmittedCommands) != 2 || card.TransmittedCommands[0][3] != byte(SlotAttestation) ||
			!bytes.HasPrefix(card.TransmittedCommands[1], yubiKeyGetDataPrefix(yubiKeyObjectAttestation)) {
			t.Fatalf("native F9 public key=%v err=%v APDUs=%X", publicKey, err, card.TransmittedCommands)
		}
	})
	t.Run("vendor certificate", func(t *testing.T) {
		card := emulator.NewCard()
		der := mustCreateYubiKeyTestCertificate(t)
		want, err := piv.CertificatePublicKey(der)
		if err != nil {
			t.Fatal(err)
		}
		setYubiKeyDataResponse(card, yubiKeyObjectAttestation, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, der)), iso7816.SwSuccess)
		a, s := NewAdapter(), newSlotDescriptionSession(card)
		key, err := a.ReadPublicKey(s, SlotAttestation)
		if err != nil || !piv.PublicKeysEqual(key, want) || len(card.TransmittedCommands) != 2 {
			t.Fatalf("F9 certificate fallback key=%v err=%v APDUs=%X", key, err, card.TransmittedCommands)
		}
		d, err := a.DescribeSlot(s, SlotAttestation)
		if err != nil || d.Slot != SlotAttestation || d.CertSource != adapters.CertificateSourceAttestation {
			t.Fatalf("unexpected F9 inspection: %+v, err=%v", d, err)
		}
	})
	t.Run("conflicting native and certificate keys", func(t *testing.T) {
		card := emulator.NewCard()
		der := mustCreateYubiKeyTestCertificate(t)
		card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
		setYubiKeyDataResponse(card, yubiKeyObjectAttestation, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, der)), iso7816.SwSuccess)
		key, err := NewAdapter().ReadPublicKey(newSlotDescriptionSession(card), SlotAttestation)
		if key != nil || !errors.Is(err, piv.ErrPublicKeyConflict) || len(card.TransmittedCommands) != 2 {
			t.Fatalf("F9 must report inconsistent evidence after one read of each source: key=%v err=%v APDUs=%X", key, err, card.TransmittedCommands)
		}
	})
	t.Run("metadata authorization", func(t *testing.T) {
		card := emulator.NewCard()
		card.SetResponse(0xF7, nil, iso7816.SwSecurityNotSatisfied)
		key, err := NewAdapter().ReadPublicKey(newSlotDescriptionSession(card), SlotAttestation)
		if key != nil || !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) || len(card.TransmittedCommands) != 1 {
			t.Fatalf("F9 metadata authorization failure must stop fallback: key=%v err=%v APDUs=%X", key, err, card.TransmittedCommands)
		}
	})
	t.Run("vendor certificate read failure", func(t *testing.T) {
		transportErr := errors.New("test attestation object transport failure")
		for _, tc := range []struct {
			name    string
			data    []byte
			failure error
		}{
			{"authorization", emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil},
			{"transport", nil, transportErr},
		} {
			t.Run(tc.name, func(t *testing.T) {
				card := emulator.NewCard()
				card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, true, yubiKeyTestPoint(t)))
				card.RegisterPrefixHandler(yubiKeyGetDataPrefix(yubiKeyObjectAttestation), func(_ *emulator.Card, _ []byte) ([]byte, error) {
					return tc.data, tc.failure
				})
				key, err := NewAdapter().ReadPublicKey(newSlotDescriptionSession(card), SlotAttestation)
				want := tc.failure
				if want == nil {
					want = iso7816.StatusError(iso7816.SwSecurityNotSatisfied)
				}
				if key != nil || !errors.Is(err, want) || len(card.TransmittedCommands) != 2 {
					t.Fatalf("F9 certificate read failure must be visible: key=%v err=%v APDUs=%X", key, err, card.TransmittedCommands)
				}
			})
		}
	})
}

func TestYubiKeyKeyMutationRejectsKnownUnsupportedCapabilities(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		pivVersion            []byte
		otpStatus             []byte
		slot                  piv.Slot
		algorithm, pin, touch byte
	}{
		{name: "RSA-4096 before 5.7", pivVersion: []byte{5, 4, 3}, slot: piv.SlotSignature, algorithm: piv.AlgRSA4096},
		{name: "Ed25519 before 5.7", pivVersion: []byte{5, 6, 0}, slot: piv.SlotSignature, algorithm: piv.AlgEd25519},
		{name: "X25519 before 5.7", pivVersion: []byte{5, 6, 0}, slot: piv.SlotSignature, algorithm: piv.AlgX25519},
		{name: "ML-DSA on YubiKey 5", pivVersion: []byte{5, 7, 4}, slot: piv.SlotSignature, algorithm: piv.AlgMLDSA44},
		{name: "cached touch before 4.3", pivVersion: []byte{4, 2, 8}, slot: piv.SlotSignature, algorithm: piv.AlgECCP256, touch: piv.TouchPolicyCached},
		{name: "retired slot on NEO", pivVersion: []byte{1, 0, 4}, otpStatus: []byte{3, 4, 9, 0, 0, 0}, slot: piv.Slot(0x82), algorithm: piv.AlgECCP256},
		{name: "explicit PIN policy on NEO", pivVersion: []byte{1, 0, 4}, otpStatus: []byte{3, 4, 9, 0, 0, 0}, slot: piv.SlotSignature, algorithm: piv.AlgECCP256, pin: piv.PinPolicyOnce},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xFD, tc.pivVersion)
			card.SetSuccessResponse(0xA4, nil)
			card.SetSuccessResponse(0x03, tc.otpStatus)
			_, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(card), tc.slot, tc.algorithm, tc.pin, tc.touch)
			if !errors.Is(err, ErrKeyMutationUnsupported) {
				t.Fatalf("expected known unsupported capability, got %v", err)
			}
			requireNoKeyMutation(t, card)
			if tc.otpStatus != nil {
				assertOTPSelectAndPIVRestore(t, card)
			}
		})
	}
	card := emulator.NewCard()
	card.SetSuccessResponse(0xFD, []byte{5, 4, 3})
	err := NewAdapter().ImportKey(newYubiKeyPolicySession(card), piv.SlotKeyManagement, piv.AlgX25519, bytes.Repeat([]byte{0x42}, 32), 0, 0)
	if !errors.Is(err, ErrKeyMutationUnsupported) {
		t.Fatalf("import also must reject X25519 for firmware 5.4: %v", err)
	}
	requireNoKeyMutation(t, card)
}

func TestYubiKeyLegacyTemplateDoesNotHideNativeAlgorithmConflict(t *testing.T) {
	const slot = piv.SlotSignature
	const standaloneTag = 0x5FFF9C
	raw := bytes.Repeat([]byte{0x25}, 32)
	legacy := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, raw)))
	standalone, err := piv.EncodePublicKeyObject(piv.AlgX25519, &piv.OpaquePublicKey{Algorithm: piv.AlgX25519, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	for _, withPublic := range []bool{false, true} {
		card := emulator.NewCard()
		setYubiKeySlotObjectResponse(t, card, slot, legacy)
		setYubiKeyDataResponse(card, standaloneTag, standalone, iso7816.SwSuccess)
		var native []byte
		if withPublic {
			native = raw
		}
		card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgEd25519, false, native))
		card.RegisterHandler(nil, func(card *emulator.Card, command []byte) ([]byte, error) {
			if !card.InTransaction {
				t.Errorf("direct SDK inspection sent %X outside the transaction", command)
			}
			return nil, emulator.ErrUnhandled
		})
		a, s := NewAdapter(), newYubiKeyPolicySession(card)
		d, err := a.DescribeSlot(s, slot)
		if err != nil || !errors.Is(d.PublicKeyError, piv.ErrPublicKeyConflict) || d.PublicKeyConsistent {
			t.Fatalf("with public=%t: conflict missing from %+v, error %v", withPublic, d, err)
		}
		if withPublic && d.PublicKeySource != adapters.PublicKeySourceMetadata {
			t.Fatalf("expected the native diagnostic key, got %+v", d)
		}
		if _, err := a.ReadPublicKey(s, slot); !errors.Is(err, piv.ErrPublicKeyConflict) {
			t.Fatalf("with public=%t: ReadPublicKey error = %v", withPublic, err)
		}
		if len(card.TransmittedCommands) != 6 {
			t.Fatalf("each direct read must inspect metadata, standard and standalone once: %X", card.TransmittedCommands)
		}
	}
}
