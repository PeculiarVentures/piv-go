package sim

import (
	"crypto/subtle"
	"encoding/binary"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func dispatchYubiKey(p profile.Profile, state *profile.State, session *cardSession, challenge *[]byte, serial uint32, cmd apdu.Command, pinFresh bool) (modelResponse, error) {
	if cmd.Proprietary {
		return modelResponse{}, ErrUnmodeled
	}
	applet := session.selected[cmd.Channel]
	if applet == profile.PIV && cmd.INS == 0x87 && p.HasPrivateKeyOperations() {
		if cmd.P2 != byte(piv.SlotManagement) {
			return yubiKeyAuthenticateSlot(p, state, cmd, session.pin, pinFresh)
		}
		if p.RetainsPrivateKey(cmd.P1) {
			return responseStatus(iso7816.SwIncorrectP1P2), nil
		}
	}
	native := len(p.YubiKeyAlgorithms) != 0
	legacyCrypto := p.UsesLegacyYubiKeyCrypto()
	if native && applet == profile.PIV {
		switch {
		case cmd.INS == 0xf7:
			if legacyCrypto {
				return responseStatus(p.YubiKeyMetadataSW), nil
			}
			return yubiKeyMetadata(p, state, cmd)
		case cmd.INS == 0x87 && cmd.P2 == byte(piv.SlotManagement):
			return yubiKeyAuthenticateManagement(state, session, challenge, cmd)
		case !legacyCrypto && cmd.INS == 0xff && cmd.P1 == 0xff:
			return yubiKeySetManagementKey(state, session, challenge, cmd)
		case cmd.INS == 0xdb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
			if selector, _, ok := parseSelector(cmd.Data, 0x5c); legacyCrypto && ok &&
				len(selector) == 3 && selector[0] == 0x5f && selector[1] == 0xff {
				return responseStatus(swWrongData), nil
			}
			return writePublicData(p, state, session, cmd)
		case cmd.INS == 0x47:
			return yubiKeyGenerateKey(p, state, session, cmd)
		case cmd.INS == piv.InsImportKey && (p.YubiKeyQualifiedCrypto || len(p.YubiKeyImportAlgorithms) != 0):
			return yubiKeyImportKey(p, state, session, cmd)
		case cmd.INS == 0xf6 && cmd.P1 == 0xff:
			if !p.YubiKeyDeleteKey {
				return responseStatus(iso7816.SwInsNotSupported), nil
			}
			return yubiKeyDeleteKey(state, session, cmd), nil
		}
	}
	if len(cmd.Data) != 0 {
		return modelResponse{}, ErrUnmodeled
	}
	if p.OTPSerial && applet == profile.OTP && cmd.INS == 0x01 && cmd.P1 == 0x10 && cmd.P2 == 0x00 {
		return modelResponse{Data: binary.BigEndian.AppendUint32(nil, serial), SW: swOK}, nil
	}
	if native && applet == profile.OTP && cmd.INS == 0x03 && cmd.P1 == 0 && cmd.P2 == 0 && !cmd.HasLe {
		return modelResponse{Data: []byte{p.Firmware[0], p.Firmware[1], p.Firmware[2], 0, 0, 0}, SW: swOK}, nil
	}
	if applet == profile.Management && cmd.INS == 0x1d && cmd.P2 == 0x00 && !cmd.HasLe {
		if p.YubiKeyPagedConfigMask != 0 && cmd.P1 <= 1 {
			return yubiKeyReadPagedConfig(p, serial, cmd.P1), nil
		}
		if cmd.P1 == 0x00 {
			var version *profile.Version
			if native && !legacyCrypto {
				version = p.Firmware
			}
			return yubiKeyReadConfig(serial, p.YubiKeyUSBMask, version), nil
		}
	}
	if applet != profile.PIV {
		return modelResponse{}, ErrUnmodeled
	}
	switch {
	case cmd.INS == 0xfd && cmd.P1 == 0x00 && cmd.P2 == 0x00:
		return modelResponse{Data: p.PIVVersion[:], SW: swOK}, nil
	case cmd.INS == 0xf8 && cmd.P1 == 0x00 && cmd.P2 == 0x00:
		if p.YubiKeySerialSW == swOK {
			return modelResponse{Data: binary.BigEndian.AppendUint32(nil, serial), SW: swOK}, nil
		}
		return responseStatus(p.YubiKeySerialSW), nil
	case cmd.INS == 0xf7 && cmd.P1 == 0x00 && yubiKeyMetadataReference(cmd.P2):
		return responseStatus(p.YubiKeyMetadataSW), nil
	case cmd.INS == 0xf7 && cmd.P1 == 0x00 && cmd.P2 == 0x96 && p.YubiKeyOCCMetadataSW != 0:
		return responseStatus(p.YubiKeyOCCMetadataSW), nil
	case cmd.INS == 0x20 && cmd.P1 == 0x00 && cmd.P2 == 0x81 && !cmd.HasLe:
		return responseStatus(p.YubiKeyPUKStatusSW), nil
	default:
		return modelResponse{}, ErrUnmodeled
	}
}

func yubiKeyReadConfig(serial uint32, usbMask byte, version *profile.Version) modelResponse {
	if usbMask == 0 {
		usbMask = 0x10 // PIV capability.
	}
	usb := []byte{usbMask}
	if version != nil {
		usb = []byte{0, usbMask}
	}
	data := append([]byte{0}, iso7816.EncodeTLV(0x01, usb)...)
	data = append(data, 0x02, 4)
	data = binary.BigEndian.AppendUint32(data, serial)
	data = append(data, iso7816.EncodeTLV(0x03, usb)...)
	if version != nil {
		data = append(data, 0x04, 1, 0x03) // USB-C keychain form factor.
		data = append(data, iso7816.EncodeTLV(0x05, version[:])...)
		data = append(data, 0x0d, 2, 0, 0x10, 0x0e, 2, 0, 0x10) // PIV supported and enabled over NFC.
	}
	data[0] = byte(len(data) - 1)
	return modelResponse{Data: data, SW: swOK}
}

func yubiKeyReadPagedConfig(p profile.Profile, serial uint32, page byte) modelResponse {
	if page == 1 {
		// Clear FIPS capable and approved masks.
		return modelResponse{Data: []byte{8, 0x14, 2, 0, 0, 0x15, 2, 0, 0}, SW: swOK}
	}
	mask := binary.BigEndian.AppendUint16(nil, p.YubiKeyPagedConfigMask)
	data := append([]byte{0}, iso7816.EncodeTLV(0x01, mask)...) // USB supported.
	data = append(data, iso7816.EncodeTLV(0x03, mask)...)       // USB enabled.
	data = append(data, 0x02, 4)
	data = binary.BigEndian.AppendUint32(data, serial)
	data = append(data, 0x04, 1, 0x03) // Ordinary USB-C keychain form factor.
	data = append(data, iso7816.EncodeTLV(0x05, p.Firmware[:])...)
	data = append(data, iso7816.EncodeTLV(0x0d, mask)...) // NFC supported.
	data = append(data, iso7816.EncodeTLV(0x0e, mask)...) // NFC enabled.
	data = append(data, 0x10, 1, 1)                       // More data.
	data[0] = byte(len(data) - 1)
	return modelResponse{Data: data, SW: swOK}
}

func yubiKeyMetadata(p profile.Profile, state *profile.State, cmd apdu.Command) (modelResponse, error) {
	if cmd.P1 != 0 {
		return responseStatus(iso7816.SwIncorrectP1P2), nil
	}
	if len(cmd.Data) != 0 || cmd.HasLe {
		return responseStatus(swWrongLength), nil
	}
	switch cmd.P2 {
	case 0x80:
		return yubiKeyRetryMetadata(state.PIN, factoryPIN, "80"), nil
	case 0x81:
		return yubiKeyRetryMetadata(state.PUK, factoryPUK, "81"), nil
	case byte(piv.SlotManagement):
		return yubiKeyManagementMetadata(state), nil
	case 0x96:
		if p.YubiKeyOCCMetadataSW != 0 {
			return responseStatus(p.YubiKeyOCCMetadataSW), nil
		}
	}
	if slot, ok := state.Slots[cmd.P2]; ok {
		return yubiKeySlotMetadata(slot, piv.Slot(cmd.P2))
	}
	return modelResponse{}, ErrUnmodeled
}

func yubiKeyRetryMetadata(retry profile.Retry, factory, selector string) modelResponse {
	isDefault := byte(subtle.ConstantTimeCompare(retry.Value, []byte(factory)))
	return modelResponse{
		Data:     []byte{0x01, 1, 0xff, 0x05, 1, isDefault, 0x06, 2, byte(retry.Max), byte(retry.Left)},
		SW:       swOK,
		Selector: selector,
	}
}

func yubiKeyMetadataReference(ref byte) bool {
	switch ref {
	case 0x80, 0x81, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e:
		return true
	default:
		return false
	}
}
