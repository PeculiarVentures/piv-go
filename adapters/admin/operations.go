package admin

import (
	"context"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ReadPINStatus resolves token-specific PIN status handling with a standard fallback.

func ReadPINStatus(runtime *adapters.Runtime, pinType piv.PINType) (adapters.PINStatus, error) {
	if err := requireRuntime(runtime); err != nil {
		return adapters.PINStatus{}, err
	}
	return readPINStatus(runtime.Session, runtime.Adapter, pinType)
}

func readPINStatus(session *adapters.Session, adapter adapters.Adapter, pinType piv.PINType) (adapters.PINStatus, error) {
	if err := requireSessionClient(session); err != nil {
		return adapters.PINStatus{}, err
	}
	if pinAdapter, ok := adapter.(adapters.PINAdapter); ok {
		session.Observe(adapters.LogLevelDebug, adapter, "read-pin-status", "using adapter-specific PIN status handling for %v", pinType)
		return pinAdapter.PINStatus(session, pinType)
	}
	session.Observe(adapters.LogLevelDebug, adapter, "read-pin-status", "falling back to standard PIV PIN status handling for %v", pinType)
	return session.Client.PINStatus(pinType)
}

// ReadManagementKeyStatus resolves token-specific management key status handling.
func ReadManagementKeyStatus(runtime *adapters.Runtime) (adapters.ManagementKeyStatus, error) {
	if err := requireRuntime(runtime); err != nil {
		return adapters.ManagementKeyStatus{}, err
	}
	return readManagementKeyStatus(runtime.Session, runtime.Adapter)
}

func readManagementKeyStatus(session *adapters.Session, adapter adapters.Adapter) (adapters.ManagementKeyStatus, error) {
	if err := requireSessionClient(session); err != nil {
		return adapters.ManagementKeyStatus{}, err
	}
	if statusAdapter, ok := adapter.(adapters.ManagementKeyStatusAdapter); ok {
		session.Observe(adapters.LogLevelDebug, adapter, "read-management-key-status", "using adapter-specific MGM status handling")
		return statusAdapter.ManagementKeyStatus(session)
	}
	return adapters.ManagementKeyStatus{}, adapters.ErrManagementKeyStatusUnsupported
}

// ChangePIN resolves token-specific PIN rotation with a standard fallback.

func ChangePIN(runtime *adapters.Runtime, oldPIN string, newPIN string) error {
	if err := requireRuntime(runtime); err != nil {
		return mutationValidationError(piv.OperationChangePIN, err)
	}
	return changePIN(runtime.Session, runtime.Adapter, oldPIN, newPIN)
}

func changePIN(session *adapters.Session, adapter adapters.Adapter, oldPIN string, newPIN string) error {
	if err := requireSessionClient(session); err != nil {
		return mutationValidationError(piv.OperationChangePIN, err)
	}
	if credentialAdapter, ok := adapter.(adapters.CredentialAdapter); ok {
		session.Observe(adapters.LogLevelInfo, adapter, "change-pin", "using adapter-specific PIN rotation")
		return delegatedMutationError(adapter, piv.OperationChangePIN, credentialAdapter.ChangePIN(session, oldPIN, newPIN))
	}
	session.Observe(adapters.LogLevelInfo, adapter, "change-pin", "falling back to standard PIV PIN rotation")
	return session.Client.ChangePIN(oldPIN, newPIN)
}

// ChangePUK resolves token-specific PUK rotation with a standard fallback.

func ChangePUK(runtime *adapters.Runtime, oldPUK string, newPUK string) error {
	if err := requireRuntime(runtime); err != nil {
		return mutationValidationError(piv.OperationChangePUK, err)
	}
	return changePUK(runtime.Session, runtime.Adapter, oldPUK, newPUK)
}

func changePUK(session *adapters.Session, adapter adapters.Adapter, oldPUK string, newPUK string) error {
	if err := requireSessionClient(session); err != nil {
		return mutationValidationError(piv.OperationChangePUK, err)
	}
	if credentialAdapter, ok := adapter.(adapters.CredentialAdapter); ok {
		session.Observe(adapters.LogLevelInfo, adapter, "change-puk", "using adapter-specific PUK rotation")
		return delegatedMutationError(adapter, piv.OperationChangePUK, credentialAdapter.ChangePUK(session, oldPUK, newPUK))
	}
	session.Observe(adapters.LogLevelInfo, adapter, "change-puk", "falling back to standard PIV PUK rotation")
	return session.Client.ChangePUK(oldPUK, newPUK)
}

// PreflightManagementKeyChange checks the new key and adapter policy without
// authenticating or writing the key. A zero algorithm uses inference on
// adapters that support it, with a read-only transaction for card metadata.
func PreflightManagementKeyChange(ctx context.Context, runtime *adapters.Runtime, newAlgorithm byte, newKey []byte, requireTouch bool) error {
	if err := requireRuntime(runtime); err != nil {
		return err
	}
	if err := requireSessionClient(runtime.Session); err != nil {
		return err
	}
	if err := validateNewManagementKey(runtime.Adapter, newAlgorithm, newKey); err != nil {
		return fmt.Errorf("new management key: %w", err)
	}
	_, touchSupported := runtime.Adapter.(adapters.ManagementKeyTouchAdapter)
	_, changeSupported := runtime.Adapter.(adapters.CredentialAdapter)
	if !touchSupported {
		if requireTouch {
			return touchManagementKeyUnsupported()
		}
		if !changeSupported {
			return adapters.ErrManagementKeyChangeUnsupported
		}
	}
	if newAlgorithm != 0 {
		return validateManagementKeyChangePolicy(ctx, runtime.Session, runtime.Adapter, newAlgorithm, newKey)
	}
	return runtime.Session.WithTransactionContext(ctx, func(session *adapters.Session) error {
		algorithm, err := adapters.ResolveManagementKeyAlgorithm(session, runtime.Adapter, newKey)
		if err != nil {
			return fmt.Errorf("new management key: %w", err)
		}
		if err := piv.ValidateManagementKey(algorithm, newKey); err != nil {
			return fmt.Errorf("new management key: %w", err)
		}
		return validateManagementKeyChangePolicy(ctx, session, runtime.Adapter, algorithm, newKey)
	})
}

func validateManagementKeyChangePolicy(ctx context.Context, session *adapters.Session, adapter adapters.Adapter, algorithm byte, key []byte) error {
	if validator, ok := adapter.(adapters.ManagementKeyChangeValidator); ok {
		return validator.ValidateManagementKeyChange(ctx, session, algorithm, key)
	}
	return nil
}

// ChangeManagementKey requires adapter support because the underlying storage is token-specific.
func ChangeManagementKey(runtime *adapters.Runtime, newAlgorithm byte, newKey []byte) error {
	return changeManagementKey(runtime, newAlgorithm, newKey, false, false)
}

// ChangeManagementKeyWithTouch rotates the management key, requesting touch
// confirmation when requireTouch is true. Adapters implementing
// ManagementKeyTouchAdapter handle the flag directly; otherwise the call
// falls back to ChangeManagementKey when touch is not required and fails as
// unsupported when it is.
func ChangeManagementKeyWithTouch(runtime *adapters.Runtime, newAlgorithm byte, newKey []byte, requireTouch bool) error {
	return changeManagementKey(runtime, newAlgorithm, newKey, requireTouch, true)
}

func changeManagementKey(runtime *adapters.Runtime, newAlgorithm byte, newKey []byte, requireTouch, allowTouchAdapter bool) error {
	const id = piv.OperationChangeManagementKey
	if err := requireRuntime(runtime); err != nil {
		return mutationValidationError(id, err)
	}
	session, adapter := runtime.Session, runtime.Adapter
	if err := requireSessionClient(session); err != nil {
		return mutationValidationError(id, err)
	}
	if err := validateNewManagementKey(adapter, newAlgorithm, newKey); err != nil {
		return mutationValidationError(id, fmt.Errorf("new management key: %w", err))
	}
	if allowTouchAdapter {
		if touchAdapter, ok := adapter.(adapters.ManagementKeyTouchAdapter); ok {
			session.Observe(adapters.LogLevelInfo, adapter, "change-management-key", "delegating touch-aware management key rotation to adapter")
			return delegatedMutationError(adapter, id, touchAdapter.ChangeManagementKeyWithTouch(session, newAlgorithm, newKey, requireTouch))
		}
	}
	if requireTouch {
		session.Observe(adapters.LogLevelInfo, adapter, "change-management-key", "adapter does not implement touch-aware management key rotation")
		return mutationValidationError(id, touchManagementKeyUnsupported())
	}
	if credentialAdapter, ok := adapter.(adapters.CredentialAdapter); ok {
		session.Observe(adapters.LogLevelInfo, adapter, "change-management-key", "delegating management key rotation to adapter")
		return delegatedMutationError(adapter, id, credentialAdapter.ChangeManagementKey(session, newAlgorithm, newKey))
	}
	session.Observe(adapters.LogLevelInfo, adapter, "change-management-key", "adapter does not implement management key rotation")
	return mutationValidationError(id, adapters.ErrManagementKeyChangeUnsupported)
}

func validateNewManagementKey(adapter adapters.Adapter, algorithm byte, key []byte) error {
	if algorithm == 0 {
		if _, allowsInference := adapter.(adapters.ManagementKeyAlgorithmAdapter); allowsInference {
			// Check the length without asking the card to resolve ambiguity.
			_, err := adapters.ResolveManagementKeyAlgorithm(nil, nil, key)
			return err
		}
	}
	return piv.ValidateManagementKey(algorithm, key)
}

func touchManagementKeyUnsupported() error {
	return fmt.Errorf("%w: adapter does not support touch-aware rotation", adapters.ErrManagementKeyChangeUnsupported)
}

// UnblockPIN resolves token-specific PIN recovery with a standard fallback.

func UnblockPIN(runtime *adapters.Runtime, puk string, newPIN string) error {
	if err := requireRuntime(runtime); err != nil {
		return mutationValidationError(piv.OperationUnblockPIN, err)
	}
	return unblockPIN(runtime.Session, runtime.Adapter, puk, newPIN)
}

func unblockPIN(session *adapters.Session, adapter adapters.Adapter, puk string, newPIN string) error {
	if err := requireSessionClient(session); err != nil {
		return mutationValidationError(piv.OperationUnblockPIN, err)
	}
	if recoveryAdapter, ok := adapter.(adapters.PINRecoveryAdapter); ok {
		session.Observe(adapters.LogLevelInfo, adapter, "unblock-pin", "using adapter-specific PIN unblock flow")
		return delegatedMutationError(adapter, piv.OperationUnblockPIN, recoveryAdapter.UnblockPIN(session, puk, newPIN))
	}
	session.Observe(adapters.LogLevelInfo, adapter, "unblock-pin", "falling back to standard PIV PIN unblock flow")
	return session.Client.UnblockPIN(puk, newPIN)
}

// ResetSlot requires adapter support because standard PIV defines only token-level reset.

func ResetSlot(runtime *adapters.Runtime, slot piv.Slot) error {
	if err := requireRuntime(runtime); err != nil {
		return mutationValidationError(piv.OperationResetSlot, err)
	}
	return resetSlot(runtime.Session, runtime.Adapter, slot)
}

func resetSlot(session *adapters.Session, adapter adapters.Adapter, slot piv.Slot) error {
	if err := requireSessionClient(session); err != nil {
		return mutationValidationError(piv.OperationResetSlot, err)
	}
	resetAdapter, ok := adapter.(adapters.SlotResetAdapter)
	if !ok {
		session.Observe(adapters.LogLevelInfo, adapter, "reset-slot", "adapter does not implement slot reset")
		return mutationValidationError(piv.OperationResetSlot, fmt.Errorf("adapters: slot reset is not supported"))
	}
	session.Observe(adapters.LogLevelInfo, adapter, "reset-slot", "delegating slot reset to adapter for %s", slot)
	return delegatedMutationError(adapter, piv.OperationResetSlot, resetAdapter.ResetSlot(session, slot))
}

// DescribeReset returns reset policy requirements for an already resolved runtime.
func DescribeReset(runtime *adapters.Runtime) (adapters.ResetRequirements, error) {
	if err := requireRuntime(runtime); err != nil {
		return adapters.ResetRequirements{}, err
	}
	if runtime.Adapter == nil {
		runtime.Session.Observe(adapters.LogLevelInfo, nil, "describe-reset", "no adapter matched selected reader")
		return adapters.ResetRequirements{}, adapters.ErrUnsupportedToken
	}

	resetAdapter, ok := runtime.Adapter.(adapters.TokenResetAdapter)
	if !ok {
		runtime.Session.Observe(adapters.LogLevelDebug, runtime.Adapter, "describe-reset", "adapter has no custom reset requirements")
		return adapters.ResetRequirements{}, nil
	}

	runtime.Session.Observe(adapters.LogLevelDebug, runtime.Adapter, "describe-reset", "reading adapter reset requirements")
	return resetAdapter.DescribeReset(runtime.Session)
}

// ResetToken resolves token reset with an adapter override and standard fallback.

func ResetToken(runtime *adapters.Runtime, params adapters.ResetTokenParams) error {
	if err := requireRuntime(runtime); err != nil {
		return mutationValidationError(piv.OperationReset, err)
	}
	return resetToken(runtime.Session, runtime.Adapter, params)
}

func resetToken(session *adapters.Session, adapter adapters.Adapter, params adapters.ResetTokenParams) error {
	if err := requireSessionClient(session); err != nil {
		return mutationValidationError(piv.OperationReset, err)
	}
	if resetAdapter, ok := adapter.(adapters.TokenResetAdapter); ok {
		session.Observe(adapters.LogLevelInfo, adapter, "reset-token", "delegating token reset to adapter")
		return delegatedMutationError(adapter, piv.OperationReset, resetAdapter.ResetToken(session, params))
	}
	session.Observe(adapters.LogLevelInfo, adapter, "reset-token", "falling back to standard PIV token reset")
	return session.Client.Reset()
}

func delegatedMutationError(adapter adapters.Adapter, id string, err error) error {
	var outcome *piv.OperationError
	if !errors.As(err, &outcome) {
		return err
	}
	if reporter, ok := adapter.(adapters.OperationOutcomeAdapter); ok && outcome != nil && outcome.Operation == id && reporter.ReportsOperationOutcome(adapter, id) {
		return err
	}
	return &piv.OperationError{Operation: id, Stage: "adapter", Outcome: piv.Unknown, Err: err}
}

func mutationValidationError(id string, err error) error {
	return operationbridge.FinishOperation(operation.New(id), err)
}

func requireRuntime(runtime *adapters.Runtime) error {
	if runtime == nil || runtime.Session == nil {
		return fmt.Errorf("adapters: session is required")
	}
	return nil
}

func requireSessionClient(session *adapters.Session) error {
	if session == nil {
		return fmt.Errorf("adapters: nil session")
	}
	if session.Client == nil {
		return fmt.Errorf("adapters: session client is required")
	}
	return nil
}
