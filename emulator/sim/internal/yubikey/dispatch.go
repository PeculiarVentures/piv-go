package yubikey

import (
	"crypto/subtle"
	"encoding/binary"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (d Driver) dispatch(x *driver.Exchange) (driver.Reply, error) {
	p := model{Profile: x.Profile, parameters: d.parameters}
	state, session, cmd := x.State, x.Session, x.Command
	if cmd.Proprietary {
		return driver.Reply{}, driver.ErrUnmodeled
	}
	applet := session.Selected[cmd.Channel]
	if p.ID == neoID && applet == managementApplet && !cmd.HasLe && (cmd.INS == 0xfd || cmd.INS == 0x03) && len(cmd.Data) == 0 {
		return driver.Status(iso7816.SwInsNotSupported), nil
	}
	if applet == profile.PIV && cmd.INS == 0x87 && p.hasPrivateKeyOperations() {
		if cmd.P2 != byte(piv.SlotManagement) {
			return runPrivateOperation(p, x)
		}
		if p.retainsPrivateKey(cmd.P1) {
			return driver.Status(iso7816.SwIncorrectP1P2), nil
		}
	}
	native := len(p.algorithms) != 0
	legacyCrypto := p.usesLegacyCrypto()
	if native && applet == profile.PIV {
		switch {
		case cmd.INS == 0xfb:
			return d.resetPIV(p, x)
		case cmd.INS == 0xfa && supportsSetPINRetries(p.ID):
			return setPINRetries(p, x), nil
		case cmd.INS == 0xf9:
			if len(p.AttestationAlgorithms) == 0 {
				return driver.Status(iso7816.SwInsNotSupported), nil
			}
			return attestKey(p, x)
		case cmd.INS == 0xf7:
			if legacyCrypto {
				return driver.Status(p.metadataSW), nil
			}
			return metadata(p, state, cmd, x.AttestationAlgorithm)
		case cmd.INS == 0x87 && cmd.P2 == byte(piv.SlotManagement):
			return authenticateManagement(p, state, session, x.Challenge, cmd)
		case cmd.INS == 0xff && cmd.P1 == 0xff:
			return setManagementKey(p, state, session, x.Challenge, cmd)
		case cmd.INS == 0xdb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
			if p.ID == yubiKey543ID {
				return writeYubiKey543Data(x)
			}
			return driver.WritePublicData(p.Profile, state, session, cmd)
		case cmd.INS == 0x47:
			return generateKey(p, state, session, cmd)
		case cmd.INS == piv.InsImportKey && (p.qualifiedCrypto || len(p.importAlgorithms) != 0):
			return importKey(p, state, session, cmd)
		case cmd.INS == 0xf6 && cmd.P1 == 0xff:
			if !p.deleteKey {
				return driver.Status(iso7816.SwInsNotSupported), nil
			}
			return deleteKey(state, session, cmd), nil
		}
	}
	if applet == profile.PIV && (p.ID == neoID || p.ID == yubiKey4ID || p.ID == yubiKey543ID) &&
		cmd.INS == 0x20 && cmd.P1 == 0 && cmd.P2 == 0 && !cmd.HasLe && !cmd.Extended &&
		(len(cmd.Data) == 0 || len(cmd.Data) == 8) {
		if p.ID == yubiKey4ID {
			return driver.Status(driver.SWWrongData), nil
		}
		return driver.Status(iso7816.SwReferencedDataNotFound), nil
	}
	if len(cmd.Data) != 0 {
		return driver.Reply{}, driver.ErrUnmodeled
	}
	serial := x.Serial
	if p.otpSerial && applet == otpApplet && cmd.INS == 0x01 && cmd.P1 == 0x10 && cmd.P2 == 0x00 {
		return driver.Reply{Data: binary.BigEndian.AppendUint32(nil, serial), SW: driver.SWOK}, nil
	}
	if native && applet == otpApplet && cmd.INS == 0x03 && cmd.P1 == 0 && cmd.P2 == 0 && !cmd.HasLe {
		return driver.Reply{Data: []byte{p.otpVersion[0], p.otpVersion[1], p.otpVersion[2], 0, 0, 0}, SW: driver.SWOK}, nil
	}
	if applet == managementApplet && cmd.INS == 0x1d && cmd.P2 == 0x00 && (!cmd.HasLe || !cmd.Extended && cmd.Le == 256) {
		if p.ID == neoID {
			return driver.Status(iso7816.SwInsNotSupported), nil
		}
		if p.pagedConfigMask != 0 && cmd.P1 <= 1 {
			return readPagedConfig(p, serial, cmd.P1), nil
		}
		if cmd.P1 == 0x00 || p.repeatConfigPage && cmd.P1 == 0x01 {
			var version *profile.Version
			if native && !legacyCrypto {
				version = p.Firmware
			}
			return readConfig(serial, p.usbMask, version), nil
		}
	}
	if applet != profile.PIV {
		return driver.Reply{}, driver.ErrUnmodeled
	}
	switch {
	case cmd.INS == 0xfd && cmd.P1 == 0x00 && cmd.P2 == 0x00:
		return driver.Reply{Data: p.PIVVersion[:], SW: driver.SWOK}, nil
	case cmd.INS == 0xf8 && cmd.P1 == 0x00 && cmd.P2 == 0x00:
		if p.serialSW == driver.SWOK {
			return driver.Reply{Data: binary.BigEndian.AppendUint32(nil, serial), SW: driver.SWOK}, nil
		}
		return driver.Status(p.serialSW), nil
	case cmd.INS == 0xf7 && cmd.P1 == 0x00 && metadataReference(cmd.P2):
		return driver.Status(p.metadataSW), nil
	case cmd.INS == 0xf7 && cmd.P1 == 0x00 && cmd.P2 == 0x96 && p.occMetadataSW != 0:
		return driver.Status(p.occMetadataSW), nil
	case cmd.INS == 0x20 && cmd.P1 == 0x00 && cmd.P2 == 0x81 && !cmd.HasLe:
		return driver.Status(p.pukStatusSW), nil
	default:
		return driver.Reply{}, driver.ErrUnmodeled
	}
}

func writeYubiKey543Data(x *driver.Exchange) (driver.Reply, error) {
	p, cmd := x.Profile, x.Command
	// Count the assembled data, including the selector and any trailer,
	// plus one byte when the final APDU includes Le.
	const maxWriteSize = 3072
	size := len(cmd.Data)
	if cmd.HasLe {
		size++
	}
	if size > maxWriteSize {
		return driver.Status(driver.SWWrongLength), nil
	}
	selector, value, ok := driver.ParseSelector(cmd.Data, 0x5c)
	if !ok {
		return driver.Status(driver.SWWrongData), nil
	}
	address := driver.AppletAddress(p, profile.PIV, profile.PIVData, selector)
	switch address.Selector {
	case "0100", "0101", "0102", "0500", "3001", "6010", "6011", "6030", "7E", "7F61", "9000":
		if !x.Session.MGM {
			return driver.Status(driver.SWSecurityStatus), nil
		}
		return driver.Status(driver.SWWrongData), nil
	}
	if binding, bound := p.Binding(address); bound && binding.WriteMGM {
		if _, rest, ok := profile.FixedTLVPrefix(value, 0x53); ok {
			cmd.Data = cmd.Data[:len(cmd.Data)-len(rest)]
		}
	}
	return driver.WritePublicData(p, x.State, x.Session, cmd)
}

func readConfig(serial uint32, usbMask byte, version *profile.Version) driver.Reply {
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
	return driver.Reply{Data: data, SW: driver.SWOK}
}

func readPagedConfig(p model, serial uint32, page byte) driver.Reply {
	if page == 1 {
		// Clear FIPS capable and approved masks.
		return driver.Reply{Data: []byte{8, 0x14, 2, 0, 0, 0x15, 2, 0, 0}, SW: driver.SWOK}
	}
	mask := binary.BigEndian.AppendUint16(nil, p.pagedConfigMask)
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
	return driver.Reply{Data: data, SW: driver.SWOK}
}

func metadata(p model, state *profile.State, cmd apdu.Command, attestationAlgorithm byte) (driver.Reply, error) {
	yubiKey543 := p.ID == yubiKey543ID
	if !yubiKey543 && cmd.P1 != 0 {
		return driver.Status(iso7816.SwIncorrectP1P2), nil
	}
	if yubiKey543 && !cmd.Extended && len(cmd.Data) == 1 {
		return driver.Status(driver.SWWrongData), nil
	}
	if len(cmd.Data) != 0 || !yubiKey543 && cmd.HasLe {
		return driver.Status(driver.SWWrongLength), nil
	}
	reply, err := metadataForReference(p, state, cmd.P2, attestationAlgorithm)
	if yubiKey543 && cmd.Extended && cmd.HasLe {
		// Extended Le can return more than 256 metadata bytes in the first frame.
		reply.FirstResponseLimit = len(reply.Data)
	}
	return reply, err
}

func metadataForReference(p model, state *profile.State, reference, attestationAlgorithm byte) (driver.Reply, error) {
	switch reference {
	case 0x00, 0xff:
		if p.ID == yubiKey543ID {
			return driver.Status(p.metadataSW), nil
		}
	case 0x80:
		return retryMetadata(state.PIN, driver.FactoryPIN, "80"), nil
	case 0x81:
		return retryMetadata(state.PUK, driver.FactoryPUK, "81"), nil
	case byte(piv.SlotManagement):
		return managementMetadata(p.FactoryManagementKey, state), nil
	case attestationReference:
		if len(p.AttestationAlgorithms) != 0 {
			return attestationMetadata(attestationAlgorithm)
		}
	case 0x96:
		if p.occMetadataSW != 0 {
			return driver.Status(p.occMetadataSW), nil
		}
	}
	if slot, ok := state.Slots[reference]; ok {
		return slotMetadata(slot, piv.Slot(reference))
	}
	return driver.Reply{}, driver.ErrUnmodeled
}

func retryMetadata(retry profile.Retry, factory, selector string) driver.Reply {
	isDefault := byte(subtle.ConstantTimeCompare(retry.Value, []byte(factory)))
	return driver.Reply{
		Data:     []byte{0x01, 1, 0xff, 0x05, 1, isDefault, 0x06, 2, byte(retry.Max), byte(retry.Left)},
		SW:       driver.SWOK,
		Selector: selector,
	}
}

func metadataReference(ref byte) bool {
	switch ref {
	case 0x80, 0x81, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e:
		return true
	default:
		return false
	}
}
