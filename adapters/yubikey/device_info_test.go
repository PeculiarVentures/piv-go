package yubikey

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func deviceInformationFrame(tlvs ...[]byte) []byte {
	frame := []byte{0}
	for _, tlv := range tlvs {
		frame = append(frame, tlv...)
	}
	frame[0] = byte(len(frame) - 1)
	return frame
}

func assertManagementAppletRestoredPIV(t *testing.T, card *emulator.Card) {
	t.Helper()
	var selections [][]byte
	for _, raw := range card.TransmittedCommands {
		if len(raw) > 1 && raw[1] == 0xA4 {
			selection, err := iso7816.ParseCommand(raw)
			if err != nil {
				t.Fatal(err)
			}
			selections = append(selections, selection.Data)
		}
	}
	if len(selections) != 3 || !bytes.Equal(selections[1], managementAID) ||
		bytes.Equal(selections[0], managementAID) || !bytes.Equal(selections[0], selections[2]) {
		t.Fatalf("expected initial PIV select, Management select and PIV restore, got %X", selections)
	}
}

func TestExtendedKeyMutationFirmwareBoundary(t *testing.T) {
	for _, tc := range []struct {
		version     [3]byte
		unsupported bool
	}{
		{[3]byte{5, 6, 9}, true},
		{[3]byte{5, 7, 0}, false},
		{[3]byte{5, 7, 3}, false},
		{[3]byte{5, 7, 4}, false},
		{[3]byte{0, 0, 1}, false},
	} {
		for _, algorithm := range []byte{piv.AlgRSA3072, piv.AlgRSA4096, piv.AlgEd25519, piv.AlgX25519} {
			for _, generate := range []bool{true, false} {
				name := fmt.Sprintf("%d.%d.%d/algorithm-%02X/generate-%t", tc.version[0], tc.version[1], tc.version[2], algorithm, generate)
				t.Run(name, func(t *testing.T) {
					card := emulator.NewCard()
					card.SetSuccessResponse(0xFD, tc.version[:])
					card.SetSuccessResponse(insGetDeviceInformation, deviceInformationFrame(iso7816.EncodeTLV(deviceTagFormFactor, []byte{0x03})))
					err := NewAdapter().preflightKeyMutation(newYubiKeyPolicySession(card), piv.SlotKeyManagement, algorithm, 0, 0, generate)
					if tc.unsupported && !errors.Is(err, ErrKeyMutationUnsupported) || !tc.unsupported && err != nil {
						t.Fatalf("preflight error = %v, want unsupported=%t", err, tc.unsupported)
					}
					requireNoKeyMutation(t, card)
				})
			}
		}
	}
}

func TestKeyMutationPreflightDistinguishesYubiKey5FIPS(t *testing.T) {
	for _, variant := range []struct {
		name       string
		page0      []byte
		page1      []byte
		expectFIPS bool
	}{
		{"FIPS form factor", deviceInformationFrame(iso7816.EncodeTLV(deviceTagFormFactor, []byte{0x83})), nil, true},
		{"FIPS capability on next page", deviceInformationFrame(iso7816.EncodeTLV(deviceTagMoreData, []byte{1})), deviceInformationFrame(iso7816.EncodeTLV(deviceTagFIPSCapable, []byte{0, deviceFIPSPIVBit})), true},
		{"FIPS approved", deviceInformationFrame(iso7816.EncodeTLV(deviceTagFIPSApproved, []byte{deviceFIPSPIVBit})), nil, true},
		{"regular form factor", deviceInformationFrame(iso7816.EncodeTLV(deviceTagFormFactor, []byte{0x03})), nil, false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			for _, operation := range []string{"RSA1024 generate", "X25519 import", "PIN Never generate"} {
				t.Run(operation, func(t *testing.T) {
					card := emulator.NewCard()
					card.SetSuccessResponse(0xFD, []byte{5, 7, 4})
					card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
					card.SetSuccessResponse(0xDB, nil)
					enqueueManagementAuth(card)
					card.SetResponse(0x47, nil, iso7816.SwWrongData)
					card.SetResponse(InsImportKey, nil, iso7816.SwWrongData)
					var pages int
					card.RegisterINSHandler(insGetDeviceInformation, func(card *emulator.Card, raw []byte) ([]byte, error) {
						if !card.InTransaction || !bytes.Equal(raw, []byte{0x00, insGetDeviceInformation, byte(pages), 0x00}) {
							t.Fatalf("unexpected device information APDU: %X", raw)
						}
						pages++
						if pages == 1 {
							return emulator.BuildSuccessResponse(variant.page0), nil
						}
						if pages == 2 && variant.page1 != nil {
							return emulator.BuildSuccessResponse(variant.page1), nil
						}
						t.Fatalf("unexpected device information page %d", pages)
						return nil, nil
					})

					a, session := NewAdapter(), newYubiKeyPolicySession(card)
					session.ReaderName = "YubiKey generic reader"
					if !variant.expectFIPS {
						session.ReaderName = "YubiKey FIPS"
					}
					var err error
					privateCommand := byte(0x47)
					switch operation {
					case "RSA1024 generate":
						_, err = a.GenerateKey(session, piv.SlotSignature, piv.AlgRSA1024, 0, 0)
					case "X25519 import":
						privateCommand = InsImportKey
						err = a.ImportKey(session, piv.SlotKeyManagement, piv.AlgX25519, bytes.Repeat([]byte{0x4A}, 32), 0, 0)
					case "PIN Never generate":
						_, err = a.GenerateKey(session, piv.SlotAuthentication, piv.AlgECCP256, piv.PinPolicyNever, 0)
					}
					assertManagementAppletRestoredPIV(t, card)
					if variant.expectFIPS {
						if !errors.Is(err, ErrKeyMutationUnsupported) {
							t.Fatalf("known FIPS restriction must stop preflight: %v", err)
						}
						requireNoKeyMutation(t, card)
					} else if !iso7816.IsStatus(err, iso7816.SwWrongData) || findCommand(card, privateCommand) == nil {
						t.Fatalf("ordinary firmware must reach the card's requested operation: %v", err)
					}
				})
			}
		})
	}
}

func TestKeyMutationPreflightFailsSafelyOnUnknownModernFIPSIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		sw   uint16
	}{
		{name: "GET DEVICE INFORMATION unavailable", sw: iso7816.SwInsNotSupported},
		{name: "incorrect frame length", data: []byte{4, 4, 1, 3}, sw: iso7816.SwSuccess},
		{name: "duplicate form factor", data: deviceInformationFrame([]byte{4, 1, 0x83}, []byte{4, 1, 3}), sw: iso7816.SwSuccess},
		{name: "omitted identity", data: deviceInformationFrame([]byte{5, 3, 5, 7, 4}), sw: iso7816.SwSuccess},
		{name: "approval alone cannot disprove FIPS capability", data: deviceInformationFrame([]byte{0x15, 1, 0}), sw: iso7816.SwSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xFD, []byte{5, 7, 4})
			card.SetResponse(insGetDeviceInformation, tc.data, tc.sw)
			_, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(card), piv.SlotSignature, piv.AlgRSA1024, 0, 0)
			if err == nil || tc.sw != iso7816.SwSuccess && !iso7816.IsStatus(err, tc.sw) {
				t.Fatalf("FIPS identity failure must be reported, got %v", err)
			}
			assertManagementAppletRestoredPIV(t, card)
			requireNoKeyMutation(t, card)
		})
	}
}

func TestKeyMutationPreflightRestoresPIVEvenWhenManagementSelectFails(t *testing.T) {
	for _, restoreStatus := range []uint16{iso7816.SwSuccess, iso7816.SwConditionsNotMet} {
		card := emulator.NewCard()
		card.SetSuccessResponse(0xFD, []byte{5, 7, 4})
		card.EnqueueResponse(0xA4, nil, iso7816.SwSuccess)
		card.EnqueueResponse(0xA4, nil, iso7816.SwFileNotFound)
		card.EnqueueResponse(0xA4, nil, restoreStatus)
		_, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(card), piv.SlotSignature, piv.AlgRSA1024, 0, 0)
		if !iso7816.IsStatus(err, iso7816.SwFileNotFound) ||
			errors.Is(err, ErrPIVRestore) != (restoreStatus != iso7816.SwSuccess) ||
			findCommand(card, insGetDeviceInformation) != nil {
			t.Fatalf("management select/restore failure must stop preflight: %v", err)
		}
		assertManagementAppletRestoredPIV(t, card)
		requireNoKeyMutation(t, card)
	}
}

func TestKeyMutationPreflightRecognizesYubiKey4FIPS(t *testing.T) {
	for _, tc := range []struct {
		algorithm, pin byte
	}{
		{algorithm: piv.AlgRSA1024},
		{algorithm: piv.AlgECCP256, pin: piv.PinPolicyNever},
	} {
		card := emulator.NewCard()
		card.SetSuccessResponse(0xFD, []byte{4, 4, 5})
		_, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(card), piv.SlotSignature, tc.algorithm, tc.pin, 0)
		if !errors.Is(err, ErrKeyMutationUnsupported) || findCommand(card, insGetDeviceInformation) != nil {
			t.Fatalf("4.4.x reports a known FIPS variant without requiring the modern identity probe: %v", err)
		}
		requireNoKeyMutation(t, card)
	}
}

func TestYubiKey4RSAGenerationChecksFullFirmwareVersion(t *testing.T) {
	for _, tc := range []struct {
		version    []byte
		algorithm  byte
		restricted bool
	}{
		{[]byte{4, 1, 9}, piv.AlgRSA2048, false},
		{[]byte{4, 2, 0}, piv.AlgRSA2048, true},
		{[]byte{4, 2, 8}, piv.AlgRSA1024, true},
		{[]byte{4, 3, 4}, piv.AlgRSA2048, true},
		{[]byte{4, 3, 5}, piv.AlgRSA2048, false},
		{[]byte{4, 2, 8}, piv.AlgECCP256, false},
	} {
		t.Run(fmt.Sprintf("%v/%02X", tc.version, tc.algorithm), func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xFD, tc.version)
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			card.SetSuccessResponse(0xDB, nil)
			card.SetResponse(0x47, nil, iso7816.SwWrongData)
			enqueueManagementAuth(card)
			_, err := NewAdapter().GenerateKey(newYubiKeyPolicySession(card), piv.SlotSignature, tc.algorithm, 0, 0)
			if tc.restricted {
				if !errors.Is(err, ErrKeyMutationUnsupported) {
					t.Fatalf("preflight accepted known-restricted firmware: %v", err)
				}
				requireNoKeyMutation(t, card)
			} else if !iso7816.IsStatus(err, iso7816.SwWrongData) || findCommand(card, 0x47) == nil {
				t.Fatalf("preflight prevented a supported card command: %v", err)
			}
		})
	}
}
