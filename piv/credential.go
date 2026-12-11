package piv

import "github.com/PeculiarVentures/piv-go/iso7816"

// CredentialKind identifies the credential presented to the card.
type CredentialKind uint8

const (
	// CredentialKindUnknown means the credential type is unavailable.
	CredentialKindUnknown CredentialKind = iota
	// CredentialPIN identifies the card PIN.
	CredentialPIN
	// CredentialPUK identifies the PIN unblocking key.
	CredentialPUK
	// CredentialManagementKey identifies the PIV management key.
	CredentialManagementKey
)

// CredentialStep identifies the role of a credential in a named operation.
type CredentialStep uint8

const (
	// CredentialStepUnknown means the role is unavailable.
	CredentialStepUnknown CredentialStep = iota
	// CredentialStepVerify identifies a standalone presentation.
	CredentialStepVerify
	// CredentialStepChange identifies presentation of the current credential before a change.
	CredentialStepChange
	// CredentialStepResetRetryCounter identifies PUK presentation during PIN unblock.
	CredentialStepResetRetryCounter
	// CredentialStepCurrentManagementKey identifies management authentication before rotation.
	CredentialStepCurrentManagementKey
	// CredentialStepNewManagementKey identifies verification of the new management key.
	CredentialStepNewManagementKey
)

// CredentialRejectedError reports the card's rejection of a presentation.
// The operation's overall outcome and whether it can be retried require
// separate evidence.
type CredentialRejectedError struct {
	Kind        CredentialKind
	Step        CredentialStep
	RetriesLeft int  // -1 when the card did not report a retry count.
	Blocked     bool // The card reported a blocked state for this presentation.
	Err         error
}

func (e *CredentialRejectedError) Error() string {
	if err := e.Unwrap(); err != nil {
		return err.Error()
	}
	return "piv: credential rejected"
}

func (e *CredentialRejectedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func credentialRejection(sw uint16, kind CredentialKind, step CredentialStep, err error) error {
	retries, ok := iso7816.IsPINRetryStatus(sw)
	if !ok {
		if sw != iso7816.SwAuthBlocked {
			return err
		}
		retries = -1
	}
	return &CredentialRejectedError{
		Kind:        kind,
		Step:        step,
		RetriesLeft: retries,
		Blocked:     retries == 0 || sw == iso7816.SwAuthBlocked,
		Err:         err,
	}
}
