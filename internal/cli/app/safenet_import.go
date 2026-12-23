package app

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (s *MutationService) safeNetKeyImportPlan(request KeyImportRequest) *OperationPlan {
	slot := SlotHex(request.Slot)
	notes := []string{"The plan validates the input key and target options. A live import checks the admin applet version, management credential, and slot state.", "SafeNet Fusion uses default PIN and touch policies."}
	notes = append(notes, fusionSlotWorkflowNotes(request.Slot)...)
	return s.planner.Build(
		fmt.Sprintf("import a %s key into empty SafeNet Fusion slot %s", request.AlgorithmName, slot),
		[]string{"16-byte AES-128 management key"},
		[]string{"store the private key and its public mirror once the card confirms the slot and its public objects are empty"},
		notes,
	)
}

func setSafeNetImportCredentials(session *adapters.Session, resolver *CredentialResolver, request SecretRequest) error {
	key, err := resolver.ResolveManagementKey(request)
	if err != nil {
		return err
	}
	if err := piv.ValidateManagementKey(piv.AlgAES128, key); err != nil {
		return UnsupportedError("SafeNet Fusion key import requires a 16-byte AES-128 management key", "provide the AES-128 key through --mgm-env or --mgm-stdin", err)
	}
	session.ManagementAlgorithm = piv.AlgAES128
	session.ManagementKey = key
	return nil
}

func safeNetKeyImportTargetError(err error) *CLIError {
	return UnsupportedError(err.Error(), "select a Fusion reader with --adapter safenet, use p256, p384, rsa2048, or rsa3072, and leave PIN and touch policies at default", err)
}

func safeNetKeyImportError(err error, slot piv.Slot) error {
	var confirmed *ConfirmedMutationError
	if errors.As(err, &confirmed) {
		return err
	}
	var end *piv.TransactionEndError
	cleanupFailed := errors.As(err, &end)
	var partial *adapters.SlotMutationError
	if errors.As(err, &partial) {
		message := fmt.Sprintf("SafeNet key import in slot %s failed at %s. The private key or public mirror may have changed.", SlotHex(slot), partial.Stage)
		if cleanupFailed {
			message += " Card transaction cleanup also failed."
		}
		return newCLIError("partial-failure", message, fusionSlotRecoveryHint(slot), 7, err)
	}

	var mapped *CLIError
	switch {
	case errors.Is(err, safenet.ErrImportTargetUnsupported):
		mapped = UnsupportedError("SafeNet Fusion key import requires admin applet v4.00", "select a Fusion reader with --adapter safenet", err)
	case errors.Is(err, safenet.ErrImportSlotNotEmpty):
		mapped = RefusedError(fmt.Sprintf("SafeNet Fusion slot %s contains a key or public data", SlotHex(slot)), "use an empty slot on a disposable Fusion token", err)
	case errors.Is(err, safenet.ErrImportSlotStateUnknown):
		mapped = RefusedError(fmt.Sprintf("cannot establish that SafeNet Fusion slot %s and its public objects are empty", SlotHex(slot)), "inspect the slot before importing", err)
	default:
		mapped = (&ErrorMapper{}).Map(err)
	}
	message := mapped.Message
	var operation *piv.OperationError
	if errors.As(err, &operation) && operation.Operation == piv.OperationImportKey {
		message = fmt.Sprintf("SafeNet key import failed at %s. %s", operation.Stage, message)
		if operation.Outcome == piv.NotSent {
			message += " No key writes were sent."
		}
	} else {
		message = "SafeNet key import could not start a card transaction. " + message + " No key writes were sent."
	}
	if cleanupFailed {
		message += " Card transaction cleanup also failed."
	}
	return newCLIError(mapped.Code, message, mapped.Hint, mapped.ExitCode, err)
}
