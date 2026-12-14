package yubikey

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrSerialNumberUnavailable means that neither PIV nor OTP supplied a serial.
var ErrSerialNumberUnavailable = errors.New("yubikey: serial number unavailable")

// SerialNumber returns the token serial number for YubiKey PIV tokens.
// It selects PIV before GET SERIAL. An unsupported instruction, incorrect
// parameters, missing reference, or invalid serial can trigger an OTP read
// and return to PIV. These selections can clear PIV authentication. If OTP
// was attempted and PIV restoration fails, the error contains ErrPIVRestore.
func (a *Adapter) SerialNumber(session *adapters.Session) ([]byte, error) {
	if err := requireSessionClient(session); err != nil {
		return nil, err
	}
	if err := session.Client.Select(); err != nil {
		return nil, fmt.Errorf("yubikey: select PIV application: %w", err)
	}

	return serialNumberForSelectedPIV(session)
}

func serialNumberForSelectedPIV(session *adapters.Session) ([]byte, error) {
	read := operationbridge.WithOperationStep(session.Client, operation.Step{Role: operation.Read})
	resp, pivErr := read.ExecuteChecked(&iso7816.Command{Ins: 0xF8, Le: 0x00})
	if pivErr == nil {
		if len(resp.Data) == 4 && resp.Data[0]|resp.Data[1]|resp.Data[2]|resp.Data[3] != 0 {
			return append([]byte(nil), resp.Data...), nil
		}
		pivErr = fmt.Errorf("invalid PIV GET SERIAL value (%d bytes)", len(resp.Data))
	} else {
		switch status, _ := piv.CommandResponseStatus(pivErr); status {
		case iso7816.SwInsNotSupported, iso7816.SwIncorrectP1P2, iso7816.SwReferencedDataNotFound:
			// These direct responses permit an OTP serial read.
		default:
			return nil, fmt.Errorf("yubikey: read serial number: %w", pivErr)
		}
	}
	serial, otpErr := executeOTP(session.Client, "read serial", &iso7816.Command{
		Cla: 0x00, Ins: 0x01, P1: 0x10, P2: 0x00, Le: 256,
	})
	if otpErr != nil {
		return nil, errors.Join(ErrSerialNumberUnavailable, fmt.Errorf("PIV GET SERIAL: %w", pivErr), otpErr)
	}
	if len(serial) != 4 || serial[0]|serial[1]|serial[2]|serial[3] == 0 {
		return nil, fmt.Errorf("%w: OTP serial has invalid value (%d bytes)", ErrSerialNumberUnavailable, len(serial))
	}
	return serial, nil
}
