package yubikey

import (
	"bytes"
	"crypto/mlkem"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func newYubiKeyPreviewStorageCard() *emulator.Card {
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xFD, []byte{0, 0, 1})
	mock.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
	return mock
}

func TestYubiKeyAdapterGenerateKeyPQC(t *testing.T) {
	tests := []struct {
		name      string
		algorithm byte
		response  []byte
	}{
		{
			name:      "rsa3072",
			algorithm: piv.AlgRSA3072,
			response: iso7816.EncodeTLV(0x7F49, append(
				iso7816.EncodeTLV(0x81, append([]byte{0x80}, bytes.Repeat([]byte{0x55}, 383)...)),
				iso7816.EncodeTLV(0x82, []byte{0x01, 0x00, 0x01})...,
			)),
		},
		{name: "ed25519", algorithm: piv.AlgEd25519, response: iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, bytes.Repeat([]byte{0x41}, 32)))},
		{name: "x25519", algorithm: piv.AlgX25519, response: iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, bytes.Repeat([]byte{0x42}, 32)))},
		{name: "mldsa44", algorithm: piv.AlgMLDSA44, response: iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x87, bytes.Repeat([]byte{0x43}, 1312)))},
		{name: "mlkem768", algorithm: piv.AlgMLKEM768, response: iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x88, bytes.Repeat([]byte{0x47}, 1184)))},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := newYubiKeyPreviewStorageCard()
			enqueueManagementAuth(mock)
			mock.SetSuccessResponse(0x47, test.response)
			mock.SetSuccessResponse(0xDB, nil)
			if _, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(mock), piv.SlotSignature, test.algorithm, 0x00, 0x00); err != nil {
				t.Fatalf("GenerateKey() error = %v", err)
			}
			if findCommand(mock, 0x47) == nil {
				t.Fatal("expected GENERATE ASYMMETRIC KEY PAIR command")
			}
			if findCommand(mock, 0xDB) == nil {
				t.Fatal("expected PUT DATA storing the generated public key")
			}
		})
	}
}

func TestYubiKeyAdapterImportKeyPQC(t *testing.T) {
	t.Run("ed25519 raw seed tag 07", func(t *testing.T) {
		seed := bytes.Repeat([]byte{0xAB}, 32)
		mock := newYubiKeyPreviewStorageCard()
		enqueueManagementAuth(mock)
		mock.SetSuccessResponse(InsImportKey, nil)
		mock.SetSuccessResponse(0xDB, nil)
		if err := NewAdapter().ImportKey(newYubiKeyPolicySession(mock), piv.SlotSignature, piv.AlgEd25519, &piv.OpaquePrivateKey{Algorithm: piv.AlgEd25519, Raw: seed}, 0x00, 0x00); err != nil {
			t.Fatalf("ImportKey() error = %v", err)
		}
		cmd := findCommand(mock, InsImportKey)
		if cmd == nil {
			t.Fatal("expected IMPORT KEY command")
		}
		if cmd[2] != piv.AlgEd25519 {
			t.Fatalf("P1 = 0x%02X, want 0xE0", cmd[2])
		}
	})
	t.Run("x25519 raw seed tag 08", func(t *testing.T) {
		seed := bytes.Repeat([]byte{0xCD}, 32)
		mock := newYubiKeyPreviewStorageCard()
		enqueueManagementAuth(mock)
		mock.SetSuccessResponse(InsImportKey, nil)
		mock.SetSuccessResponse(0xDB, nil)
		if err := NewAdapter().ImportKey(newYubiKeyPolicySession(mock), piv.SlotKeyManagement, piv.AlgX25519, seed, 0x00, 0x00); err != nil {
			t.Fatalf("ImportKey() error = %v", err)
		}
		if findCommand(mock, InsImportKey) == nil {
			t.Fatal("expected IMPORT KEY command")
		}
	})
	t.Run("mlkem768 seed tag 0A stores derived ek", func(t *testing.T) {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatalf("GenerateKey768() error = %v", err)
		}
		seed := dk.Bytes()
		wantEK := dk.EncapsulationKey().Bytes()
		mock := newYubiKeyPreviewStorageCard()
		enqueueManagementAuth(mock)
		mock.SetSuccessResponse(InsImportKey, nil)
		mock.SetSuccessResponse(0xDB, nil)
		if err := NewAdapter().ImportKey(newYubiKeyPolicySession(mock), piv.SlotKeyManagement, piv.AlgMLKEM768, &piv.OpaquePrivateKey{Algorithm: piv.AlgMLKEM768, Raw: seed}, 0x00, 0x00); err != nil {
			t.Fatalf("ImportKey() error = %v", err)
		}
		cmd := findCommand(mock, InsImportKey)
		if cmd == nil {
			t.Fatal("expected IMPORT KEY command")
		}
		if cmd[2] != piv.AlgMLKEM768 {
			t.Fatalf("P1 = 0x%02X, want 0xE6", cmd[2])
		}
		parsed, err := iso7816.ParseCommand(cmd)
		if err != nil {
			t.Fatalf("parse import: %v", err)
		}
		tlvs, _ := iso7816.ParseAllTLV(parsed.Data)
		if field := iso7816.FindTag(tlvs, 0x0A); field == nil || !bytes.Equal(field.Value, seed) {
			t.Fatalf("tag 0x0A must carry the 64-byte seed in %X", parsed.Data[:16])
		}
		// The stored slot object must carry the derived encapsulation
		// key under tag 0x88. Large keys span chunked PUT DATA writes,
		// so concatenate every parsed 0xDB payload before searching.
		var stored []byte
		for _, raw := range mock.TransmittedCommands {
			if len(raw) > 1 && raw[1] == 0xDB {
				chunk, err := iso7816.ParseCommand(raw)
				if err != nil {
					t.Fatalf("parse PUT DATA: %v", err)
				}
				stored = append(stored, chunk.Data...)
			}
		}
		if len(stored) == 0 {
			t.Fatal("expected PUT DATA storing the imported public key")
		}
		if !bytes.Contains(stored, wantEK) {
			t.Fatal("stored slot object must contain the derived encapsulation key")
		}
	})
}

func TestYubiKeyManagedMLDSAImport(t *testing.T) {
	const algorithm = piv.AlgMLDSA65
	seed := bytes.Repeat([]byte{0x23}, piv.MLDSASeedLength)
	public, err := piv.MLDSAPublicKeyFromSeed(algorithm, seed)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name         string
		version      []byte
		status       uint16
		transportErr error
		match        bool
		uncertain    bool
		omitPublic   bool
	}{
		{name: "installed", version: []byte{6, 0, 0}, status: iso7816.SwSuccess, match: true},
		{name: "wrong metadata", version: []byte{6, 0, 0}, status: iso7816.SwSuccess},
		{name: "metadata without public key", version: []byte{6, 0, 0}, status: iso7816.SwSuccess, omitPublic: true},
		{name: "rejected by card", version: []byte{6, 0, 0}, status: iso7816.SwWrongData},
		{name: "applet exception", version: []byte{6, 0, 0}, status: iso7816.SwUnknown, uncertain: true},
		{name: "transport status", version: []byte{6, 0, 0}, status: iso7816.SwWrongData, transportErr: iso7816.StatusError(iso7816.SwWrongData), uncertain: true},
		{name: "preview applet version", version: []byte{0, 0, 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			card := newYubiKeyPreviewStorageCard()
			card.SetSuccessResponse(0xFD, test.version)
			card.EnqueueResponse(0xF7, nil, iso7816.SwFileNotFound)
			metadataKey := bytes.Clone(public)
			if !test.match {
				metadataKey[0] ^= 1
			}
			if test.omitPublic {
				data := append(iso7816.EncodeTLV(0x01, []byte{algorithm}), iso7816.EncodeTLV(0x02, []byte{0x02, 0x01})...)
				card.SetSuccessResponse(0xF7, data)
			} else {
				card.SetSuccessResponse(0xF7, encodeYubiKey6SlotMetadata(t, algorithm, iso7816.EncodeTLV(0x87, metadataKey)))
			}
			card.SetResponse(InsImportKey, nil, test.status)
			if test.transportErr != nil {
				card.RegisterINSHandler(InsImportKey, func(*emulator.Card, []byte) ([]byte, error) {
					return nil, test.transportErr
				})
			}
			card.SetSuccessResponse(0xDB, nil)
			enqueueManagementAuth(card)
			err := NewAdapter().ImportKey(newYubiKeyPolicySession(card), piv.SlotSignature, algorithm, seed, piv.PinPolicyOnce, piv.TouchPolicyAlways)
			importCmd := findCommand(card, InsImportKey)
			write := findCommand(card, 0xDB)
			switch {
			case test.version[0] == 0:
				if !errors.Is(err, ErrKeyMutationUnsupported) || importCmd != nil || write != nil || findCommand(card, 0x87) != nil {
					t.Fatalf("unknown preview was not rejected before authentication: %v", err)
				}
				return
			case test.status != iso7816.SwSuccess:
				var partial *adapters.SlotMutationError
				if !iso7816.IsStatus(err, test.status) || errors.As(err, &partial) != test.uncertain ||
					test.uncertain && !partial.PrivateKeyMayHaveChanged || write != nil {
					t.Fatalf("card rejection did not preserve public objects: %v", err)
				}
			case !test.match:
				var partial *adapters.SlotMutationError
				if !errors.Is(err, piv.ErrPublicKeyConflict) || !errors.As(err, &partial) || !partial.PrivateKeyMayHaveChanged || write == nil {
					t.Fatalf("expected old public evidence cleared and partial mutation on invalid metadata: %v", err)
				}
			default:
				if err != nil || write == nil {
					t.Fatalf("expected import and cleanup: %v", err)
				}
			}
			command, err := iso7816.ParseCommand(importCmd)
			if err != nil || command.P1 != algorithm || command.P2 != byte(piv.SlotSignature) {
				t.Fatalf("invalid ML-DSA import command: %v", err)
			}
			want := iso7816.EncodeTLV(0x09, seed)
			want = append(want, iso7816.EncodeTLV(piv.TagPinPolicy, []byte{piv.PinPolicyOnce})...)
			want = append(want, iso7816.EncodeTLV(piv.TagTouchPolicy, []byte{piv.TouchPolicyAlways})...)
			if !bytes.Equal(command.Data, want) {
				t.Fatal("ML-DSA import payload does not contain the expected seed and policies")
			}
		})
	}
}

func TestYubiKeyAdapterImportKeyDerivesPublicKey(t *testing.T) {
	// P1: raw-seed import must store the derived public half, not the
	// seed itself, in the publicly readable slot object. Vectors:
	// Ed25519 RFC 8032 Section 7.1 TEST 1 (seed -> pub) and X25519
	// RFC 7748 Section 6.1 (mirrored in Go crypto/ecdh test vectors).
	edSeed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	edPub, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	xSeed, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	xPub, _ := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	tests := []struct {
		name      string
		algorithm byte
		slot      piv.Slot
		priv      interface{}
		seed      []byte
		wantPub   []byte
	}{
		{name: "ed25519-opaque", algorithm: piv.AlgEd25519, slot: piv.SlotSignature, priv: &piv.OpaquePrivateKey{Algorithm: piv.AlgEd25519, Raw: edSeed}, seed: edSeed, wantPub: edPub},
		{name: "x25519-bytes", algorithm: piv.AlgX25519, slot: piv.SlotKeyManagement, priv: xSeed, seed: xSeed, wantPub: xPub},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if bytes.Equal(test.seed, test.wantPub) {
				t.Fatal("vector seed must differ from public key")
			}
			mock := newYubiKeyPreviewStorageCard()
			enqueueManagementAuth(mock)
			mock.SetSuccessResponse(InsImportKey, nil)
			mock.SetSuccessResponse(0xDB, nil)
			var err error
			switch k := test.priv.(type) {
			case *piv.OpaquePrivateKey:
				err = NewAdapter().ImportKey(newYubiKeyPolicySession(mock), test.slot, test.algorithm, k, 0x00, 0x00)
			case []byte:
				err = NewAdapter().ImportKey(newYubiKeyPolicySession(mock), test.slot, test.algorithm, k, 0x00, 0x00)
			default:
				t.Fatalf("unexpected priv type %T", test.priv)
			}
			if err != nil {
				t.Fatalf("ImportKey() error = %v", err)
			}
			var stored []byte
			for _, raw := range mock.TransmittedCommands {
				if len(raw) > 1 && raw[1] == 0xDB {
					chunk, err := iso7816.ParseCommand(raw)
					if err != nil {
						t.Fatalf("parse PUT DATA: %v", err)
					}
					stored = append(stored, chunk.Data...)
				}
			}
			if len(stored) == 0 {
				t.Fatal("expected PUT DATA storing the imported public key")
			}
			if !bytes.Contains(stored, test.wantPub) {
				t.Fatalf("stored object must contain derived public key %X", test.wantPub)
			}
			if bytes.Contains(stored, test.seed) && !bytes.Equal(test.seed, test.wantPub) {
				// The seed must not leak into the public object. The
				// check is Contains because the stored wrapper may
				// coincidentally share short runs, but for these
				// vectors the full 32-byte seed must be absent.
				t.Fatalf("stored object must not contain the seed %X", test.seed)
			}
		})
	}
}

func TestYubiKeyAdapterCalculateSecret(t *testing.T) {
	peer := bytes.Repeat([]byte{0x11}, 32)
	secret := bytes.Repeat([]byte{0x22}, 32)
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0x87, iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, secret)))
	got, err := NewAdapter().CalculateSecret(newYubiKeyPolicySession(mock), piv.SlotKeyManagement, peer)
	if err != nil {
		t.Fatalf("CalculateSecret() error = %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("secret must round-trip verbatim")
	}
	cmd := findCommand(mock, 0x87)
	if cmd == nil {
		t.Fatal("expected GENERAL AUTHENTICATE command")
	}
	if cmd[2] != piv.AlgX25519 {
		t.Fatalf("P1 = 0x%02X, want 0xE1", cmd[2])
	}
}

func TestYubiKeyAdapterDecapsulate(t *testing.T) {
	ciphertext := bytes.Repeat([]byte{0xC7}, 1088)
	secret := bytes.Repeat([]byte{0x5E}, 32)
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0x87, iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, secret)))
	got, err := NewAdapter().Decapsulate(newYubiKeyPolicySession(mock), piv.SlotKeyManagement, piv.AlgMLKEM768, ciphertext)
	if err != nil {
		t.Fatalf("Decapsulate() error = %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("secret must round-trip verbatim")
	}
	cmd := findCommand(mock, 0x87)
	if cmd == nil {
		t.Fatal("expected GENERAL AUTHENTICATE command")
	}
	if cmd[2] != piv.AlgMLKEM768 {
		t.Fatalf("P1 = 0x%02X, want 0xE6", cmd[2])
	}
	// Wrong ciphertext length rejects before any APDU.
	bad := emulator.NewCard()
	if _, err := NewAdapter().Decapsulate(newYubiKeyPolicySession(bad), piv.SlotKeyManagement, piv.AlgMLKEM768, []byte{0x01}); err == nil {
		t.Fatal("expected error for short ciphertext")
	}
	if len(bad.TransmittedCommands) != 0 {
		t.Fatalf("no APDU must be sent on rejection, got %d commands", len(bad.TransmittedCommands))
	}
}

func TestYubiKeyAdapterDeleteKeyClearsStaleTemplate(t *testing.T) {
	// F2 regression: generate stores a public key template in the slot
	// object; delete must clear it so later inspection reports the slot
	// empty and key public reports absent instead of stale bytes.
	seed := bytes.Repeat([]byte{0xA5}, 32)
	mock := newYubiKeyPreviewStorageCard()
	enqueueManagementAuth(mock)
	mock.SetSuccessResponse(0x47, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, seed)))
	mock.SetSuccessResponse(0xA4, nil)
	tag, err := PublicKeyObjectID(piv.SlotSignature)
	if err != nil {
		t.Fatal(err)
	}
	prefix := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(tag))
	var publicObject []byte
	mock.RegisterPrefixHandler(yubiKeyGetDataPrefix(tag), func(_ *emulator.Card, _ []byte) ([]byte, error) {
		if publicObject == nil {
			return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
		}
		return emulator.BuildSuccessResponse(publicObject), nil
	})
	mock.RegisterINSHandler(0xDB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		cmd, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		if bytes.HasPrefix(cmd.Data, prefix) {
			publicObject = append([]byte(nil), cmd.Data[len(prefix):]...)
		}
		return emulator.BuildSuccessResponse(nil), nil
	})
	if _, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(mock), piv.SlotSignature, piv.AlgEd25519, 0x00, 0x00); err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	if key, err := piv.ParseManagedPublicKeyObject(publicObject); err != nil || !piv.PublicKeysEqual(key, &piv.OpaquePublicKey{Algorithm: piv.AlgEd25519, Raw: seed}) {
		t.Fatalf("generated standalone object must contain the new key: %v", err)
	}

	enqueueManagementAuth(mock)
	mock.SetSuccessResponse(0xF6, nil)
	if err := NewAdapter().DeleteKey(newYubiKeyPolicySession(mock), piv.SlotSignature); err != nil {
		t.Fatalf("DeleteKey() error = %v", err)
	}

	// The card now holds an empty slot object and metadata reports the slot
	// empty (GET METADATA 0xF7 answers "not found").
	if !bytes.Equal(publicObject, iso7816.EncodeTLV(0x53, nil)) {
		t.Fatalf("standalone key object was not cleared: %X", publicObject)
	}
	mock.SetResponse(0xF7, nil, uint16(iso7816.SwFileNotFound))
	session := newYubiKeyPolicySession(mock)
	description, err := NewAdapter().DescribeSlot(session, piv.SlotSignature)
	if err != nil {
		t.Fatalf("DescribeSlot() error = %v", err)
	}
	if description.KeyPresent {
		t.Fatal("slot must report no key after generate->delete")
	}
	if description.KeyUnknown {
		t.Fatal("slot with authoritative empty metadata must not be unknown")
	}
	if description.CertPresent {
		t.Fatal("slot must report no certificate after generate->delete")
	}
	if _, err := NewAdapter().ReadPublicKey(session, piv.SlotSignature); err == nil {
		t.Fatal("ReadPublicKey() must fail on the cleared slot")
	}
}

func TestYubiKeyManagedMLDSAImportClearsOldPublicObjects(t *testing.T) {
	const algorithm = piv.AlgMLDSA65
	slot := piv.SlotSignature
	seed := bytes.Repeat([]byte{0x23}, piv.MLDSASeedLength)
	public, err := piv.MLDSAPublicKeyFromSeed(algorithm, seed)
	if err != nil {
		t.Fatal(err)
	}
	owned, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	marker := (replacementMarker{kind: replacementAcknowledged}).encode(slot)
	certificate := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
	empty := iso7816.EncodeTLV(0x53, nil)
	for _, tc := range []struct {
		name       string
		standalone []byte
		failingTag uint
		stage      string
	}{
		{name: "owned", standalone: owned},
		{name: "marked", standalone: marker},
		{name: "standalone clear rejected", standalone: owned, failingTag: signatureStandaloneTag, stage: "clear previous public key"},
		{name: "certificate clear rejected", standalone: marker, failingTag: piv.ObjectCertDigitalSig, stage: "clear previous certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := newCertificateStorage(t, certificate, tc.standalone)
			storage.SetSuccessResponse(0xFD, []byte{6, 0, 0})
			storage.EnqueueResponse(0xF7, nil, iso7816.SwFileNotFound)
			storage.SetSuccessResponse(0xF7, encodeYubiKey6SlotMetadata(t, algorithm, iso7816.EncodeTLV(0x87, public)))
			storage.SetSuccessResponse(InsImportKey, nil)
			storage.writeError[tc.failingTag] = iso7816.SwSecurityNotSatisfied
			storage.beforeWrite = func(uint, []byte) (uint16, error) {
				if findCommand(storage.Card, InsImportKey) == nil {
					t.Fatal("public records cleared before IMPORT KEY")
				}
				return 0, nil
			}
			enqueueManagementAuth(storage.Card)
			err := NewAdapter().ImportKey(newYubiKeyPolicySession(storage.Card), slot, algorithm, seed, 0, 0)
			var partial *adapters.SlotMutationError
			if tc.failingTag != 0 {
				if !errors.As(err, &partial) || !partial.PrivateKeyMayHaveChanged || partial.Stage != tc.stage || partial.Slot != slot ||
					!iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
					t.Fatalf("expected partial import at %q, got %v", tc.stage, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			wantStandalone, wantCertificate, writes := empty, empty, 2
			switch tc.failingTag {
			case signatureStandaloneTag:
				wantStandalone, wantCertificate, writes = tc.standalone, certificate, 1
			case piv.ObjectCertDigitalSig:
				wantCertificate = certificate
			}
			if len(storage.writes) != writes || storage.writes[0] != signatureStandaloneTag ||
				!bytes.Equal(storage.objects[signatureStandaloneTag], wantStandalone) ||
				!bytes.Equal(storage.objects[piv.ObjectCertDigitalSig], wantCertificate) {
				t.Fatalf("unexpected cleanup result after %v, writes=%X", err, storage.writes)
			}
		})
	}
}
