package adapters

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrKeyDeletionStateUnknown means inspection could not establish whether the
// slot contains a private key.
var ErrKeyDeletionStateUnknown = errors.New("slot key state is unknown")

// StageWriteCertificate identifies a failure at the attempt to write the
// certificate object during installation.
const StageWriteCertificate = "write certificate"

// StageGenerateKey identifies a failure at the command that generates the key.
// If the command outcome is uncertain, the card may still have created the key.
const StageGenerateKey = "generate command"

// SlotMutationError reports a non-atomic operation. Public storage may already
// have changed. PrivateKeyMayHaveChanged also covers lost command responses:
// callers must inspect/recover the slot before retrying a key replacement.
type SlotMutationError struct {
	Slot      piv.Slot
	Operation string
	Stage     string
	// CertificateWriteAttempted is true when certificate installation reached
	// the certificate write, including failures in later verification or cleanup.
	// Read back the slot to determine which certificate is present.
	CertificateWriteAttempted bool
	PrivateKeyMayHaveChanged  bool
	Err                       error
}

func (e *SlotMutationError) Error() string {
	return fmt.Sprintf("%s slot %s partially completed at %s (private key may have changed: %t): %v", e.Operation, e.Slot, e.Stage, e.PrivateKeyMayHaveChanged, e.Err)
}
func (e *SlotMutationError) Unwrap() error { return e.Err }
