package adapters

import (
	"crypto/sha256"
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
	KeyDeletionNone   KeyDeletionStrategy = "none"
	KeyDeletionNative KeyDeletionStrategy = "native"
	// KeyDeletionNativeOrReplacement describes a plan that tries native
	// deletion before considering an explicitly authorized replacement.
	KeyDeletionNativeOrReplacement KeyDeletionStrategy = "native-or-replacement"
	KeyDeletionVendorReset         KeyDeletionStrategy = "vendor-reset"
	KeyDeletionPublicCleanup       KeyDeletionStrategy = "public-cleanup"
	KeyDeletionReplacement         KeyDeletionStrategy = "replacement"
)

// KeyDeletionPlan describes a read-only assessment of one slot. An unknown
// private-key state may still have an explicit deletion strategy.
type KeyDeletionPlan struct {
	Slot            piv.Slot            `json:"slot"`
	Strategy        KeyDeletionStrategy `json:"strategy"`
	PrivateKeyState SlotState           `json:"private_key_state"`
	// Replacement records the assessment for an opt-in plan. Strategy states
	// whether the plan can use replacement or only attempt native deletion.
	Replacement *KeyDeletionReplacementPlan `json:"replacement,omitempty"`
}

// KeyDeletionReplacementPlan describes the read-only replacement assessment.
type KeyDeletionReplacementPlan struct {
	// IdentityObservable is true when the adapter can compare the current
	// private key's public fingerprint with independently read card metadata.
	IdentityObservable bool `json:"identity_observable"`
	// AlreadyLogical is true when the card still holds a confirmed replacement
	// and its public records have been cleared.
	AlreadyLogical bool `json:"already_logically_deleted,omitempty"`
	// MarkerStorageUnavailable reports that this slot requires a fingerprint
	// marker for replacement and its standalone storage is unavailable.
	MarkerStorageUnavailable bool `json:"marker_storage_unavailable,omitempty"`
	// RecheckToken binds the plan to the card and its observed slot contents.
	// It must be carried unchanged into ApplyPlannedKeyDeletion.
	RecheckToken [sha256.Size]byte `json:"-"`
}

// Needed reports whether deletion or public cleanup requires a card command.
func (p KeyDeletionPlan) Needed() bool {
	return p.Strategy != "" && p.Strategy != KeyDeletionNone &&
		(p.Replacement == nil || !p.Replacement.AlreadyLogical)
}

// KeyDeletionOutcome describes a completed deletion or cleanup.
type KeyDeletionOutcome string

const (
	KeyDeletionAlreadyAbsent  KeyDeletionOutcome = "already-absent"
	KeyDeletionPhysical       KeyDeletionOutcome = "physical-deletion"
	KeyDeletionPublicCleaned  KeyDeletionOutcome = "public-cleaned"
	KeyDeletionLogical        KeyDeletionOutcome = "logical-deletion"
	KeyDeletionReplaced       KeyDeletionOutcome = "key-replaced"
	KeyDeletionAlreadyLogical KeyDeletionOutcome = "already-logically-deleted"
)

// KeyDeletionResult reports a completed slot operation. Physical deletion
// means the card acknowledged an explicit removal command. It does not certify
// storage sanitization or establish that a key was present before the command.
// Logical deletion means fresh card metadata matches a recorded replacement
// key. A key-replaced outcome means generation was acknowledged and the slot
// contains a replacement key whose durable identity is unobservable.
type KeyDeletionResult struct {
	Strategy        KeyDeletionStrategy `json:"strategy"`
	Outcome         KeyDeletionOutcome  `json:"outcome"`
	PrivateKeyState SlotState           `json:"private_key_state"`
}

// Changed reports whether the card acknowledged deletion, replacement, or public cleanup.
func (r KeyDeletionResult) Changed() bool {
	return r.Outcome == KeyDeletionPhysical || r.Outcome == KeyDeletionPublicCleaned ||
		r.Outcome == KeyDeletionLogical || r.Outcome == KeyDeletionReplaced
}

// KeyDeletionResultAdapter extends the existing key deletion interfaces with
// strategy and outcome information. Deletion revalidates the plan in its own
// card transaction. SlotMutationError identifies incomplete operations.
type KeyDeletionResultAdapter interface {
	PlanKeyDeletion(session *Session, slot piv.Slot) (KeyDeletionPlan, error)
	DeleteKeyWithResult(session *Session, slot piv.Slot) (KeyDeletionResult, error)
	// ApplyPlannedKeyDeletion rechecks the slot named in the plan. A
	// public-only plan requires continued private-key absence. A physical
	// no-op plan requires continued absence of the key and its public
	// objects. A plan permitting replacement requires the same observable target state.
	ApplyPlannedKeyDeletion(session *Session, slot piv.Slot, plan KeyDeletionPlan) (KeyDeletionResult, error)
}

// KeyDeletionOptions enables explicitly requested deletion strategies.
type KeyDeletionOptions struct {
	// AllowReplacement permits generation of a placeholder key when the card
	// explicitly reports that native deletion is unsupported.
	AllowReplacement bool
}

// KeyDeletionOptionsAdapter optionally plans deletion with additional strategies.
type KeyDeletionOptionsAdapter interface {
	KeyDeletionResultAdapter
	PlanKeyDeletionWithOptions(session *Session, slot piv.Slot, options KeyDeletionOptions) (KeyDeletionPlan, error)
}

// SlotResetResultAdapter extends SlotResetAdapter with the deletion outcome.
type SlotResetResultAdapter interface {
	ResetSlotWithResult(session *Session, slot piv.Slot) (KeyDeletionResult, error)
}
