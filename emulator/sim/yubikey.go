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
	if applet != profile.PIV {
		return modelResponse{}, ErrUnmodeled
	}
	switch {
	case cmd.INS == 0xfd && cmd.P1 == 0x00 && cmd.P2 == 0x00:
		return modelResponse{Data: p.PIVVersion[:], SW: swOK}, nil
	case cmd.INS == 0xf8 && cmd.P1 == 0x00 && cmd.P2 == 0x00:
		return responseStatus(p.YubiKeySerialSW), nil
	case cmd.INS == 0xf7 && cmd.P1 == 0x00 && neoMetadataReference(cmd.P2):
		return responseStatus(p.YubiKeyMetadataSW), nil
	case cmd.INS == 0x20 && cmd.P1 == 0x00 && cmd.P2 == 0x81 && !cmd.HasLe:
		return responseStatus(p.YubiKeyPUKStatusSW), nil
	default:
		return modelResponse{}, ErrUnmodeled
	}
}

func neoMetadataReference(ref byte) bool {
	switch ref {
	case 0x80, 0x81, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e:
		return true
	default:
		return false
	}
}
