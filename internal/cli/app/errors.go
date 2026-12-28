package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

var wrongPINPattern = regexp.MustCompile(`wrong pin,?\s*(\d+) retries remaining`)

// ExitError is returned by the command layer after output has been rendered.
type ExitError struct {
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("exit code %d", e.Code)
}

// CLIError is the normalized user-facing error model.
type CLIError struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
	ExitCode int    `json:"-"`
	Cause    error  `json:"-"`
}

func (e *CLIError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// Unwrap exposes the underlying cause for errors.As and errors.Is.
func (e *CLIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// ConfirmedMutationError reports a successful changing callback followed by
// an error ending its transaction.
type ConfirmedMutationError struct {
	Action string
	Slot   piv.Slot
	Err    error
}

func (e *ConfirmedMutationError) Error() string {
	return fmt.Sprintf("%s in slot %s completed before card transaction cleanup failed", e.Action, SlotName(e.Slot))
}

func (e *ConfirmedMutationError) Unwrap() error { return e.Err }

// ErrorMapper translates low-level errors into the stable CLI error contract.
type ErrorMapper struct{}

// Map normalizes an arbitrary execution error.
func (m *ErrorMapper) Map(err error) *CLIError {
	if err == nil {
		return nil
	}
	var cliErr *CLIError
	if errors.As(err, &cliErr) {
		return cliErr
	}
	if errors.Is(err, piv.ErrInvalidPINLength) {
		return newCLIError("usage-error", "verification value must be 1 to 8 bytes long", "count bytes, including spaces and any multibyte characters", 1, err)
	}
	var managementMutation *adapters.ManagementKeyMutationError
	if errors.As(err, &managementMutation) {
		message := fmt.Sprintf("management key may have changed (%s failed)", managementMutation.Stage)
		if managementMutation.Verified {
			message = "management key changed and was verified before card transaction cleanup failed"
		}
		return newCLIError("partial-failure", message, "check management key status and confirm which credential is active before retrying rotation", 7, err)
	}
	switch {
	case errors.Is(err, safenet.ErrManagementKeyRotationRequiresAES128):
		return UnsupportedError(err.Error(), "use --new-alg aes128 with a 16-byte new key", err)
	case errors.Is(err, safenet.ErrFusionRSA1024GenerationUnsupported):
		return UnsupportedError(safenet.ErrFusionRSA1024GenerationUnsupported.Error(), "use --alg p256 or --alg p384", err)
	case errors.Is(err, yubikey.ErrAESManagementKeyRequiresNewerFirmware):
		return UnsupportedError(err.Error(), "use --new-alg 3des with a 24-byte new key if 3DES is permitted, or select a YubiKey with firmware 5.4.2 or later", err)
	case errors.Is(err, adapters.ErrManagementKeyChangeUnsupported):
		return UnsupportedError(err.Error(), "run piv info --sections capabilities to check the selected adapter", err)
	}
	var confirmed *ConfirmedMutationError
	if errors.As(err, &confirmed) {
		return newCLIError("partial-failure", confirmed.Error(), "inspect the slot before running another mutation", 7, err)
	}
	var partial *adapters.SlotMutationError
	if errors.As(err, &partial) {
		hint := "inspect the slot before retrying; public storage may already have changed"
		var replacement *adapters.CertificateReplacementError
		if errors.As(err, &replacement) {
			hint = fmt.Sprintf("check with piv cert export %s using the same --reader and --adapter options before retrying", SlotHex(partial.Slot))
		}
		return newCLIError("partial-failure", partial.Error(), hint, 7, err)
	}
	if errors.Is(err, adapters.ErrCertificateKeyMismatch) {
		return newCLIError("certificate-key-mismatch", "the certificate public key does not match the slot key", "use a certificate issued for the slot's public key", 6, err)
	}
	if errors.Is(err, piv.ErrPublicKeyConflict) {
		hint := "inspect the native key metadata, stored public key and certificate"
		if errors.Is(err, adapters.ErrCertificateRecoveredKeyConflict) {
			hint = "restore consistent public key evidence before retrying certificate deletion"
		}
		return newCLIError("public-key-conflict", "the slot contains conflicting public key material", hint, 6, err)
	}
	if errors.Is(err, piv.ErrMalformedPublicObject) {
		return newCLIError("invalid-public-object", "the slot contains malformed public data", "inspect the slot data objects before replacing them", 7, err)
	}
	if errors.Is(err, adapters.ErrCertificateKeyInconsistent) {
		return newCLIError("public-key-conflict", "the slot contains inconsistent public key evidence", "inspect the slot data objects before retrying", 6, err)
	}
	if errors.Is(err, adapters.ErrInvalidCertificate) {
		return IOError("unable to parse certificate input", "provide a supported PEM or DER encoded X.509 certificate", err)
	}
	if errors.Is(err, piv.ErrPublicKeyNotFound) {
		return NotFoundError("the slot public key is not available", "inspect slot state with piv slot show <slot>", err)
	}
	if errors.Is(err, adapters.ErrCertificateKeyStorageUnavailable) {
		return UnsupportedError(err.Error(), "use an adapter that can retain the slot public key separately", err)
	}
	if errors.Is(err, adapters.ErrCertificateKeyUnsupported) {
		return UnsupportedError(err.Error(), "use a slot backed by an algorithm that supports certificates", err)
	}
	if errors.Is(err, adapters.ErrKeyDeletionPlanChanged) {
		return RefusedError(err.Error(), "inspect the slot and rerun key deletion with a new plan", err)
	}
	if errors.Is(err, yubikey.ErrKeyDeletionUnsupported) {
		return UnsupportedError(err.Error(), "use --allow-replacement to permit replacement on eligible YubiKey slots", err)
	}
	if errors.Is(err, yubikey.ErrKeyReplacementStorageUnavailable) {
		return UnsupportedError(err.Error(), "this slot needs a writable standalone object for the replacement key fingerprint", err)
	}
	if errors.Is(err, yubikey.ErrKeyReplacementRequiresInspection) {
		return RefusedError(err.Error(), "inspect the slot before explicitly reprovisioning it", err)
	}
	if errors.Is(err, yubikey.ErrKeyReplacementPublicEvidenceUnavailable) {
		return RefusedError(err.Error(), "inspect the slot with piv slot show <slot>", err)
	}
	if errors.Is(err, safenet.ErrSlotResetPublicObject) {
		return RefusedError(err.Error(), "inspect the standard slot object with piv slot show", err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return TransportError("the operation timed out", "increase --timeout or rerun with --trace ops", err)
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return IOError("local file operation failed", "check the file path and permissions", err)
	}
	var pcscErr *pcsc.Error
	if errors.As(err, &pcscErr) {
		return TransportError("smart card transport failed", "rerun with piv doctor or specify --reader explicitly", err)
	}
	if errors.Is(err, adapters.ErrInitializationNotSupported) {
		return UnsupportedError("initialization is not supported on the selected token", "use piv info to inspect token capabilities")
	}
	if errors.Is(err, adapters.ErrUnsupportedToken) {
		return UnsupportedError("the selected token is not supported by the available adapters", "rerun with --adapter standard only if you need standard PIV access")
	}
	if errors.Is(err, adapters.ErrSerialNumberUnsupported) {
		return UnsupportedError("serial number is not available on the selected token", "rerun with piv info --sections summary")
	}
	if errors.Is(err, adapters.ErrTokenLabelUnsupported) {
		return UnsupportedError("token label is not available on the selected token", "rerun with piv info --sections summary")
	}
	if status, ok := iso7816.StatusWordFromError(err); ok {
		if retries, ok := iso7816.IsPINRetryStatus(status); ok {
			return AuthError("PIN verification failed", fmt.Sprintf("verify the PIN and retry; %d retries remain", retries), err)
		}
		switch status {
		case iso7816.SwFileNotFound, iso7816.SwReferencedDataNotFound:
			return NotFoundError("the requested slot or object is not present", "inspect the token with piv slot list or piv diag object list", err)
		case iso7816.SwSecurityNotSatisfied:
			return AuthError("the token rejected the supplied credential", "verify the secret and retry", err)
		case iso7816.SwAuthBlocked:
			return AuthError("the credential is blocked", "use piv pin status or piv puk status to inspect retry counters", err)
		case iso7816.SwConditionsNotMet:
			return RefusedError("the token refused the requested operation", "check whether the token policy requires additional authentication")
		case iso7816.SwWrongData, iso7816.SwWrongLength, iso7816.SwIncorrectP1P2:
			return UsageError("the request is not valid for the selected token", "double-check the command arguments and input data")
		case iso7816.SwInsNotSupported, iso7816.SwClaNotSupported:
			return UnsupportedError("the selected token does not support this operation", "inspect capabilities with piv info")
		default:
			return TransportError("card communication failed", "rerun with --trace apdu to inspect the exchange", err)
		}
	}
	if errors.Is(err, adapters.ErrCertificateKeyRead) {
		return TransportError("could not read slot evidence for certificate import", "inspect the slot with piv slot show <slot>", err)
	}
	lower := strings.ToLower(err.Error())
	if match := wrongPINPattern.FindStringSubmatch(lower); len(match) == 2 {
		return AuthError("PIN verification failed", fmt.Sprintf("verify the PIN and retry; %s retries remain", match[1]), err)
	}
	switch {
	case strings.Contains(lower, "wrong pin"):
		return AuthError("PIN verification failed", "verify the PIN and retry", err)
	case strings.Contains(lower, "management authenticate") || strings.Contains(lower, "management key") && strings.Contains(lower, "authenticate"):
		return AuthError("management key authentication failed", "verify the management key and algorithm", err)
	case strings.Contains(lower, "unsupported") || strings.Contains(lower, "not supported"):
		return UnsupportedError("the selected token does not support this operation", "inspect capabilities with piv info", err)
	case strings.Contains(lower, "confirmation"):
		return RefusedError("confirmation is required", "rerun with --yes or confirm the operation interactively")
	case strings.Contains(lower, "slot") && strings.Contains(lower, "not present"):
		return NotFoundError("the requested slot is empty", "inspect slot state with piv slot show <slot>", err)
	default:
		return InternalError("unexpected internal error", "rerun with --trace ops and inspect the failure", err)
	}
}

// UsageError creates a validation error mapped to exit code 1.
func UsageError(message string, hint string) *CLIError {
	return &CLIError{Code: "usage-error", Message: message, Hint: hint, ExitCode: 1}
}

// TargetError creates a target selection error mapped to exit code 2.
func TargetError(code string, message string, hint string) *CLIError {
	return &CLIError{Code: code, Message: message, Hint: hint, ExitCode: 2}
}

// AuthError creates an authentication error mapped to exit code 3.
func AuthError(message string, hint string, cause ...error) *CLIError {
	return newCLIError("authentication-failed", message, hint, 3, cause...)
}

// UnsupportedError creates a capability error mapped to exit code 4.
func UnsupportedError(message string, hint string, cause ...error) *CLIError {
	return newCLIError("unsupported-capability", message, hint, 4, cause...)
}

// NotFoundError creates a not-found error mapped to exit code 5.
func NotFoundError(message string, hint string, cause ...error) *CLIError {
	return newCLIError("not-found", message, hint, 5, cause...)
}

// RefusedError creates a policy or confirmation refusal mapped to exit code 6.
func RefusedError(message string, hint string, cause ...error) *CLIError {
	return newCLIError("operation-refused", message, hint, 6, cause...)
}

// TransportError creates a transport error mapped to exit code 7.
func TransportError(message string, hint string, cause ...error) *CLIError {
	return newCLIError("transport-failure", message, hint, 7, cause...)
}

// IOError creates a local input or output error mapped to exit code 8.
func IOError(message string, hint string, cause ...error) *CLIError {
	return newCLIError("io-error", message, hint, 8, cause...)
}

// InternalError creates an unexpected error mapped to exit code 9.
func InternalError(message string, hint string, cause ...error) *CLIError {
	return newCLIError("internal-error", message, hint, 9, cause...)
}

func newCLIError(code string, message string, hint string, exitCode int, cause ...error) *CLIError {
	var wrapped error
	if len(cause) > 0 {
		wrapped = cause[0]
	}
	return &CLIError{Code: code, Message: message, Hint: hint, ExitCode: exitCode, Cause: wrapped}
}
