package piv

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

// PINType represents a PIV PIN reference.
type PINType byte

// PIN reference values.
const (
	PINTypeCard PINType = 0x80
	PINTypePUK  PINType = 0x81
)

// ErrInvalidPINLength indicates that a value submitted for PIN or PUK verification
// is empty or longer than eight bytes.
var ErrInvalidPINLength = errors.New("piv: verification value must be 1 to 8 bytes long")

// DefaultState describes what the provider observed about a credential's
// factory value.
type DefaultState uint8

const (
	// DefaultUnknown means the factory state could not be established.
	DefaultUnknown DefaultState = iota
	// DefaultFactory means the credential is reported as set to its factory value.
	DefaultFactory
	// DefaultChanged means the credential is reported as different from its factory value.
	DefaultChanged
)

// DefaultReason explains an unknown factory state.
type DefaultReason uint8

const (
	// DefaultReasonNone accompanies a known state or an unreported observation.
	DefaultReasonNone DefaultReason = iota
	// DefaultReasonUnsupported means the card rejected GET METADATA itself
	// as unsupported.
	DefaultReasonUnsupported
	// DefaultReasonTagMissing means metadata omitted the factory flag.
	DefaultReasonTagMissing
	// DefaultReasonMalformed means the factory flag was invalid or repeated.
	DefaultReasonMalformed
	// DefaultReasonUnreliable means a known limitation affects the flag.
	DefaultReasonUnreliable
	// DefaultReasonUnverifiable means the flag's reliability for this device
	// has not been established.
	DefaultReasonUnverifiable
)

// PINStatus describes the observed state of a PIV reference value.
// Use named fields in composite literals. Factory observations participate
// in equality and are included in the default JSON encoding.
type PINStatus struct {
	Type        PINType
	RetriesLeft int
	// MaxRetries is -1 when the token cannot report the configured limit.
	// -2 denotes an effectively unlimited retry counter.
	MaxRetries int
	Blocked    bool
	Verified   bool
	// The zero pair (DefaultUnknown, DefaultReasonNone) means the provider
	// supplied no factory observation. A known state has DefaultReasonNone.
	DefaultState  DefaultState
	DefaultReason DefaultReason
}

// PINStatus sends an empty VERIFY in the current applet to read the state of
// the specified reference without presenting a value. It supplies no factory
// observation. CommandResponseStatus identifies a direct VERIFY failure.
func (c *Client) PINStatus(pinType PINType) (PINStatus, error) {
	status := PINStatus{Type: pinType, RetriesLeft: -1, MaxRetries: -1}

	c = c.defaultOperationStep(operation.Step{Role: operation.Read})
	resp, directStatus, err := c.sendCommandWithInitialStatus(verifyPINStatusCommand(pinType))
	if err != nil {
		return status, fmt.Errorf("piv: read pin status: %w", &commandExecutionError{err: err})
	}

	if resp.IsSuccess() {
		status.Verified = true
		return status, nil
	}
	if directStatus>>8 == 0x61 {
		directStatus = 0
	}
	if retries, ok := iso7816.IsPINRetryStatus(directStatus); ok {
		status.RetriesLeft = retries
		status.Blocked = retries == 0
		return status, nil
	}
	if directStatus == iso7816.SwAuthBlocked {
		status.Blocked = true
		status.RetriesLeft = 0
		return status, nil
	}
	return status, fmt.Errorf("piv: read pin status: %w", &commandExecutionError{status: directStatus, err: resp.Err()})
}

// VerifyPINWithType presents a PIN of the specified type. The PIN must be 1
// to 8 bytes long. The card may establish authentication or consume a retry.
// For PINTypeCard, a direct retry or blocked status is a CredentialRejectedError.
func (c *Client) VerifyPINWithType(pinType PINType, pin string) error {
	cmd, err := verifyPINCommand(pinType, pin)
	if err != nil {
		return err
	}
	resp, initialStatus, err := c.defaultOperationStep(operation.Step{Role: operation.Present}).sendCommandWithInitialStatus(cmd)
	if err != nil {
		return fmt.Errorf("piv: verify pin: %w", err)
	}
	if err := resp.Err(); err != nil {
		if retries, ok := iso7816.IsPINRetryStatus(resp.StatusWord()); ok {
			err = fmt.Errorf("piv: verify pin: wrong PIN, %d retries remaining: %w", retries, err)
		} else {
			err = fmt.Errorf("piv: verify pin: %w", err)
		}
		if pinType == PINTypeCard {
			return credentialRejection(initialStatus, CredentialPIN, CredentialStepVerify, err)
		}
		return err
	}
	return nil
}

// ChangePIN changes the cardholder PIN using CHANGE REFERENCE DATA.
// A direct retry or blocked status for the current PIN is a CredentialRejectedError.
func (c *Client) ChangePIN(oldPIN string, newPIN string) error {
	return c.changeReferenceData(PINTypeCard, oldPIN, newPIN, OperationChangePIN, "change pin", CredentialPIN)
}

// ChangePUK changes the PUK using CHANGE REFERENCE DATA.
// A direct retry or blocked status for the current PUK is a CredentialRejectedError.
func (c *Client) ChangePUK(oldPUK string, newPUK string) error {
	return c.changeReferenceData(PINTypePUK, oldPUK, newPUK, OperationChangePUK, "change puk", CredentialPUK)
}

// UnblockPIN resets the PIN retry counter using the PUK and installs a new PIN.
// A direct retry or blocked status for the PUK is a CredentialRejectedError.
func (c *Client) UnblockPIN(puk string, newPIN string) (err error) {
	c, tracker := c.startOperation(OperationUnblockPIN)
	defer func() { err = FinishOperation(tracker, err) }()

	cmd, err := resetRetryCounterCommand(puk, newPIN)
	if err != nil {
		return err
	}
	tracker.SetStage("write")
	c = c.defaultOperationStep(operation.Step{Stage: "write", Role: operation.Target})
	resp, initialStatus, err := c.sendCommandWithInitialStatus(cmd)
	if err != nil {
		return fmt.Errorf("piv: unblock pin: %w", err)
	}
	if err := resp.Err(); err != nil {
		return credentialRejection(initialStatus, CredentialPUK, CredentialStepResetRetryCounter, fmt.Errorf("piv: unblock pin: %w", err))
	}
	tracker.Confirm()
	return nil
}

func (c *Client) changeReferenceData(pinType PINType, currentValue string, newValue string, operationID string, label string, kind CredentialKind) (err error) {
	c, tracker := c.startOperation(operationID)
	defer func() { err = FinishOperation(tracker, err) }()

	cmd, err := changeReferenceDataCommand(pinType, currentValue, newValue)
	if err != nil {
		return err
	}
	tracker.SetStage("write")
	c = c.defaultOperationStep(operation.Step{Stage: "write", Role: operation.Target})
	resp, initialStatus, err := c.sendCommandWithInitialStatus(cmd)
	if err != nil {
		return fmt.Errorf("piv: %s: %w", label, err)
	}
	if err := resp.Err(); err != nil {
		return credentialRejection(initialStatus, kind, CredentialStepChange, fmt.Errorf("piv: %s: %w", label, err))
	}
	tracker.Confirm()
	return nil
}
