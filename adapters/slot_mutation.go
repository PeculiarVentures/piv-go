package adapters

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrKeyDeletionStateUnknown means inspection could not establish whether the
// slot contains a private key.
var ErrKeyDeletionStateUnknown = errors.New("slot key state is unknown")

// SlotMutationError reports a non-atomic operation. Public storage may already
// have changed. PrivateKeyMayHaveChanged also covers lost command responses:
// callers must inspect/recover the slot before retrying a key replacement.
type SlotMutationError struct {
	Slot                     piv.Slot
	Operation                string
	Stage                    string
	PrivateKeyMayHaveChanged bool
	Err                      error
}

func (e *SlotMutationError) Error() string {
	return fmt.Sprintf("%s slot %s partially completed at %s (private key may have changed: %t): %v", e.Operation, e.Slot, e.Stage, e.PrivateKeyMayHaveChanged, e.Err)
}
func (e *SlotMutationError) Unwrap() error { return e.Err }
