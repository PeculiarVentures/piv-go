package adapters

import (
	"fmt"

	"github.com/PeculiarVentures/piv-go/piv"
)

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
