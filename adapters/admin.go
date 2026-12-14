package adapters

import (
	"context"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/piv"
)

// PINStatus aliases the standard PIV PIN status model used by adapter helpers.
type PINStatus = piv.PINStatus

// ErrManagementKeyStatusUnsupported means the selected adapter cannot report
// management-key retry status. Callers can distinguish it from a read failure.
var ErrManagementKeyStatusUnsupported = errors.New("adapters: management key status is not supported")

const (
	// UnknownRetries represents an unavailable retry counter value.
	UnknownRetries = -1
	// UnlimitedRetries represents a retry counter that is effectively unlimited.
	UnlimitedRetries = -2
)

// ManagementKeyStatus describes the observed state of a management key.
// When a provider cannot determine retries, it should set RetriesLeft and MaxRetries
// to UnknownRetries. If retries are effectively unlimited, use UnlimitedRetries.
// Use named fields in composite literals. Factory and algorithm observations
// participate in equality and are included in the default JSON encoding.
type ManagementKeyStatus struct {
	RetriesLeft int
	MaxRetries  int
	Blocked     bool
	// The zero pair (piv.DefaultUnknown, piv.DefaultReasonNone) means the
	// provider supplied no factory observation.
	DefaultState  piv.DefaultState
	DefaultReason piv.DefaultReason
	// Algorithm is the PIV algorithm ID reported by the card, or zero when
	// there is no observation.
	Algorithm byte
}

// PINAdapter exposes token-specific status handling for card PIN references.
type PINAdapter interface {
	// PINStatus reports the current state of the specified PIN reference.
	PINStatus(session *Session, pinType piv.PINType) (PINStatus, error)
}

// ManagementKeyStatusAdapter exposes token-specific MGM status handling.
type ManagementKeyStatusAdapter interface {
	// ManagementKeyStatus reports the current state of the management key.
	ManagementKeyStatus(session *Session) (ManagementKeyStatus, error)
}

// CredentialAdapter exposes administrative credential rotation flows.
type CredentialAdapter interface {
	// ChangePIN rotates the cardholder PIN.
	ChangePIN(session *Session, oldPIN string, newPIN string) error
	// ChangePUK rotates the PUK.
	ChangePUK(session *Session, oldPUK string, newPUK string) error
	// ChangeManagementKey rotates the management key using the session's current
	// management credentials and the new key material.
	ChangeManagementKey(session *Session, newAlgorithm byte, newKey []byte) error
}

// ManagementKeyTouchAdapter exposes management key rotation with an explicit
// touch-requirement flag. It extends CredentialAdapter without changing it:
// adapters that only implement CredentialAdapter keep the non-touch behavior.
type ManagementKeyTouchAdapter interface {
	// ChangeManagementKeyWithTouch rotates the management key using the
	// session's current management credentials and the new key material,
	// requiring touch confirmation for management operations when
	// requireTouch is true.
	ChangeManagementKeyWithTouch(session *Session, newAlgorithm byte, newKey []byte, requireTouch bool) error
}

// ErrManagementKeyChangeUnsupported reports an unsupported rotation policy.
var ErrManagementKeyChangeUnsupported = errors.New("management key rotation is not supported")

// ManagementKeyChangeValidator checks adapter policy for an explicit new
// management key before confirmation or a dry run. It may read the card, but
// must not authenticate or mutate it.
type ManagementKeyChangeValidator interface {
	ValidateManagementKeyChange(ctx context.Context, session *Session, algorithm byte, key []byte) error
}

// ManagementKeyMutationError reports a failure after a management key write
// took effect or may have taken effect. Verified reports that the new key was
// accepted before transaction cleanup failed.
type ManagementKeyMutationError struct {
	Stage    string
	Verified bool
	Err      error
}

func (e *ManagementKeyMutationError) Error() string {
	if e.Verified {
		return fmt.Sprintf("management key changed and verified before %s failed: %v", e.Stage, e.Err)
	}
	return fmt.Sprintf("management key may have changed (%s failed): %v", e.Stage, e.Err)
}

func (e *ManagementKeyMutationError) Unwrap() error { return e.Err }

// ManagementKeyRejectionAdapter interprets a direct failing response to the
// second GENERAL AUTHENTICATE of management-key authentication.
type ManagementKeyRejectionAdapter interface {
	// ClassifyManagementKeyRejection returns err unchanged or a
	// *piv.CredentialRejectedError wrapping err with the given step. This
	// method does not send APDUs.
	ClassifyManagementKeyRejection(sw uint16, step piv.CredentialStep, err error) error
}

// ManagementKeyAlgorithmAdapter resolves the algorithm used for ambiguous
// management key encodings such as 24-byte YubiKey management keys.
type ManagementKeyAlgorithmAdapter interface {
	// ManagementKeyAlgorithm returns the management key algorithm to use for the
	// provided key material.
	ManagementKeyAlgorithm(session *Session, key []byte) (byte, error)
}

// PINRecoveryAdapter exposes PIN recovery using the PUK.
type PINRecoveryAdapter interface {
	// UnblockPIN resets the PIN retry counter and installs a new PIN.
	UnblockPIN(session *Session, puk string, newPIN string) error
}

// SlotResetAdapter exposes vendor-specific slot reset independently of token reset.
type SlotResetAdapter interface {
	// ResetSlot clears vendor-specific state associated with a slot.
	ResetSlot(session *Session, slot piv.Slot) error
}

// TokenResetAdapter exposes token reset policy and execution. A provider need
// not support individual slot reset to supply its own token reset procedure.
type TokenResetAdapter interface {
	// DescribeReset returns the reset policy requirements for the token.
	DescribeReset(session *Session) (ResetRequirements, error)
	// ResetToken resets the selected PIV application using adapter-specific parameters.
	ResetToken(session *Session, params ResetTokenParams) error
}

// ResetAdapter combines both reset capabilities for providers supporting them.
// Kept for compatibility; dispatch checks each capability independently.
type ResetAdapter interface {
	SlotResetAdapter
	TokenResetAdapter
}

// ResetRequirements describes the policy requirements for a token reset flow.
type ResetRequirements struct {
	// RequiresPUK reports whether the reset flow requires a PUK value.
	RequiresPUK bool
	// Fields describes the credential inputs required by the reset flow.
	Fields []InitializationField
}

// ResetDefaultsAdapter optionally reports the public factory credentials installed by a successful reset.
type ResetDefaultsAdapter interface {
	ResetDefaults() ResetDefaults
}

// ResetDefaults holds the factory credentials restored by a token reset.
type ResetDefaults struct {
	PIN string
	PUK string
	// ManagementAlgorithm is zero when the default algorithm depends on the device.
	ManagementAlgorithm byte
	ManagementKey       []byte
}

// ResetTokenParams carries token reset input values.
type ResetTokenParams struct {
	// PUK is the current PUK value used by tokens that require it for reset.
	PUK string
}

// ResolveManagementKeyAlgorithm determines the algorithm to use for the
// provided management key material, consulting the adapter when the key length
// is ambiguous.
func ResolveManagementKeyAlgorithm(session *Session, adapter Adapter, key []byte) (byte, error) {
	switch len(key) {
	case 16:
		return piv.AlgAES128, nil
	case 24:
		if algorithmAdapter, ok := adapter.(ManagementKeyAlgorithmAdapter); ok {
			algorithm, err := algorithmAdapter.ManagementKeyAlgorithm(session, key)
			if err != nil {
				return 0, err
			}
			if algorithm != 0 {
				return algorithm, nil
			}
		}
		return piv.Alg3DES, nil
	case 32:
		return piv.AlgAES256, nil
	default:
		return 0, fmt.Errorf("unsupported management key length %d", len(key))
	}
}
