package adapters

import (
	"errors"

	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrKeyDeletionPlanChanged reports that a plan cannot be applied to the
// requested slot or that its current state no longer allows the planned
// strategy. No deletion takes place.
var ErrKeyDeletionPlanChanged = errors.New("slot state changed after deletion was planned")

// KeyDeletionStrategy describes the operation needed to delete a slot key.
type KeyDeletionStrategy string

const (
	KeyDeletionNone          KeyDeletionStrategy = "none"
	KeyDeletionNative        KeyDeletionStrategy = "native"
	KeyDeletionVendorReset   KeyDeletionStrategy = "vendor-reset"
	KeyDeletionPublicCleanup KeyDeletionStrategy = "public-cleanup"
)

// KeyDeletionPlan describes a read-only assessment of one slot. An unknown
// private-key state may still have an explicit deletion strategy.
type KeyDeletionPlan struct {
	Slot            piv.Slot            `json:"slot"`
	Strategy        KeyDeletionStrategy `json:"strategy"`
	PrivateKeyState SlotState           `json:"private_key_state"`
}

// Needed reports whether deletion or public cleanup requires a card command.
func (p KeyDeletionPlan) Needed() bool { return p.Strategy != "" && p.Strategy != KeyDeletionNone }

// KeyDeletionOutcome describes a completed deletion or cleanup.
type KeyDeletionOutcome string

const (
	KeyDeletionAlreadyAbsent KeyDeletionOutcome = "already-absent"
	KeyDeletionPhysical      KeyDeletionOutcome = "physical-deletion"
	KeyDeletionPublicCleaned KeyDeletionOutcome = "public-cleaned"
)

// KeyDeletionResult reports a completed slot operation. Physical deletion
// means the card acknowledged an explicit removal command. It does not certify
// storage sanitization or establish that a key was present before the command.
type KeyDeletionResult struct {
	Strategy        KeyDeletionStrategy `json:"strategy"`
	Outcome         KeyDeletionOutcome  `json:"outcome"`
	PrivateKeyState SlotState           `json:"private_key_state"`
}

// Changed reports whether the card acknowledged deletion or public cleanup.
func (r KeyDeletionResult) Changed() bool {
	return r.Outcome == KeyDeletionPhysical || r.Outcome == KeyDeletionPublicCleaned
}

// KeyDeletionResultAdapter extends the existing key deletion interfaces with
// strategy and outcome information. Deletion revalidates the plan in its own
// card transaction. SlotMutationError identifies incomplete operations.
type KeyDeletionResultAdapter interface {
	PlanKeyDeletion(session *Session, slot piv.Slot) (KeyDeletionPlan, error)
	DeleteKeyWithResult(session *Session, slot piv.Slot) (KeyDeletionResult, error)
	// ApplyPlannedKeyDeletion rechecks the slot named in the plan. A
	// public-only plan requires continued private-key absence. A no-op
	// plan requires continued absence of the key and its public objects.
	ApplyPlannedKeyDeletion(session *Session, slot piv.Slot, plan KeyDeletionPlan) (KeyDeletionResult, error)
}

// SlotResetResultAdapter extends SlotResetAdapter with the deletion outcome.
type SlotResetResultAdapter interface {
	ResetSlotWithResult(session *Session, slot piv.Slot) (KeyDeletionResult, error)
}
