package app

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func fusionAdapter(runtime *adapters.Runtime) *safenet.Adapter {
	adapter, ok := runtime.Adapter.(*safenet.Adapter)
	if ok && adapter.SupportsRetiredSlots(runtime.Session) {
		return adapter
	}
	return nil
}

func requireFusionForRetiredSlot(runtime *adapters.Runtime, slot piv.Slot) error {
	if piv.IsRetiredSlot(slot) && fusionAdapter(runtime) == nil {
		return UnsupportedError(fmt.Sprintf("retired slot %s requires a SafeNet Fusion token", SlotHex(slot)), "select a Fusion reader with --adapter safenet")
	}
	return nil
}

func fusionContainerError(err error) string {
	switch {
	case errors.Is(err, safenet.ErrFusionAdminVersionUnsupported):
		return "SafeNet admin applet version is unsupported or unverified (expected v4.00)"
	case errors.Is(err, safenet.ErrFusionSlotMetadataWrongReference):
		return "Fusion slot metadata has the wrong key reference"
	case errors.Is(err, safenet.ErrFusionSlotMetadataInvalid):
		return "Invalid or unexpected Fusion slot metadata"
	}
	if status, ok := piv.CommandResponseStatus(err); ok {
		return fmt.Sprintf("Fusion slot metadata unavailable (card status %04X)", status)
	}
	return "Card communication failed while reading Fusion slot metadata"
}

func fusionRetiredPublicReadError(err error, slot piv.Slot, object string, absent bool) error {
	hint := fmt.Sprintf("inspect slot state with piv slot show %s on the same reader", SlotHex(slot))
	if absent {
		return NotFoundError(fmt.Sprintf("the requested %s is not present", object), hint, err)
	}
	// A missing-object status inside a failed continuation or transport can
	// describe the exchange failure without proving the requested object absent.
	if iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) {
		return TransportError(fmt.Sprintf("could not establish the %s state for SafeNet Fusion slot %s", object, SlotHex(slot)), hint, err)
	}
	return err
}

func fusionSlotWorkflowNotes(slot piv.Slot) []string {
	notes := []string{"See docs/safenet-fusion.md for the Fusion v4.00 hardware qualification matrix."}
	if slot == piv.SlotSignature {
		notes = append(notes, "The Fusion v4.00 hardware qualification run skipped slot 9C because it was occupied.")
	}
	if piv.IsRetiredSlot(slot) {
		notes = append(notes, "Use cert export to save an existing certificate.")
	}
	return notes
}

// redactRetiredCertificateMutationError avoids rendering underlying card or
// transport error details along with the retired-slot certificate outcome.
func redactRetiredCertificateMutationError(err error, slot piv.Slot) error {
	if !piv.IsRetiredSlot(slot) {
		return err
	}
	var partial *adapters.SlotMutationError
	if !errors.As(err, &partial) {
		return err
	}
	message := fmt.Sprintf("SafeNet %s in slot %s failed at %s. Public storage may have changed.", partial.Operation, SlotHex(slot), partial.Stage)
	var end *piv.TransactionEndError
	if errors.As(err, &end) {
		message += " Card transaction cleanup also failed."
	}
	hint := fmt.Sprintf("check with piv cert export %s using the same --reader and --adapter options before retrying", SlotHex(slot))
	return newCLIError("partial-failure", message, hint, 7, err)
}

func fusionSlotClearNotes(slot piv.Slot, dryRun bool, plan *adapters.KeyDeletionPlan) []string {
	notes := fusionSlotWorkflowNotes(slot)
	if dryRun {
		notes = append(notes, "The plan does not authenticate or verify any cleanup writes.")
	}
	if plan == nil || plan.PrivateKeyState == adapters.SlotStateUnknown {
		notes = append(notes, "Private-key state may be unknown. Public objects alone cannot establish whether a private key is present.")
	}
	return notes
}

func fusionSlotRecoveryHint(slot piv.Slot) string {
	selector := SlotHex(slot)
	return fmt.Sprintf("inspect with piv slot show %s on the same reader. Use piv setup reset-slot %s only if you intend to clear that slot", selector, selector)
}

func fusionSlotClearError(err error, slot piv.Slot) error {
	var confirmed *ConfirmedMutationError
	if errors.As(err, &confirmed) {
		return newCLIError("partial-failure", confirmed.Error(), fmt.Sprintf("inspect with piv slot show %s on the same reader before performing another mutation", SlotHex(slot)), 7, err)
	}
	var partial *adapters.SlotMutationError
	if errors.As(err, &partial) {
		message := fmt.Sprintf("SafeNet %s in slot %s failed at %s. Public storage may have changed.", partial.Operation, SlotHex(slot), partial.Stage)
		if partial.PrivateKeyMayHaveChanged {
			message += " The private key may have changed."
		}
		var end *piv.TransactionEndError
		if errors.As(err, &end) {
			message += " Card transaction cleanup also failed."
		}
		return newCLIError("partial-failure", message, fusionSlotRecoveryHint(slot), 7, err)
	}
	return err
}
