package sim

import (
	"encoding/binary"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
)

func dispatchYubiKey(p profile.Profile, serial uint32, applet string, cmd apdu.Command) (modelResponse, error) {
	if cmd.Proprietary || len(cmd.Data) != 0 {
		return modelResponse{}, ErrUnmodeled
	}
	if p.OTPSerial && applet == profile.OTP && cmd.INS == 0x01 && cmd.P1 == 0x10 && cmd.P2 == 0x00 {
		return modelResponse{Data: binary.BigEndian.AppendUint32(nil, serial), SW: swOK}, nil
	}
	if applet == profile.Management && cmd.INS == 0x1d && cmd.P1 == 0x00 && cmd.P2 == 0x00 && !cmd.HasLe {
		return yubiKeyReadConfig(serial, p.YubiKeyUSBMask), nil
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

func yubiKeyReadConfig(serial uint32, usbMask byte) modelResponse {
	if usbMask == 0 {
		usbMask = 0x10 // PIV capability in the original profile.
	}
	data := []byte{0, 0x01, 1, usbMask, 0x02, 4}
	data = binary.BigEndian.AppendUint32(data, serial)
	data = append(data, 0x03, 1, usbMask)
	data[0] = byte(len(data) - 1)
	return modelResponse{Data: data, SW: swOK}
}

func yubiKeyMetadataReference(ref byte) bool {
	switch ref {
	case 0x80, 0x81, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e:
		return true
	default:
		return false
	}
}
