package piv

import (
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
)

func init() {
	operationbridge.RegisterClient(operationbridge.ClientAccess[*Client]{
		WithOperation:            (*Client).withOperation,
		WithOperationStep:        (*Client).withOperationStep,
		WithCommandEvidence:      (*Client).withCommandEvidence,
		ConfirmOperationFallback: (*Client).confirmOperationFallback,
	}, finishOperation)
}

// Outcome describes the known result of a named operation on the card.
type Outcome uint8

const (
	// Unknown means that evidence of the operation's result is incomplete.
	Unknown Outcome = iota
	// NotSent means no target, preparatory, or restoration mutation command
	// was transmitted. Authentication state, retry counters, and the selected
	// applet may still have changed.
	NotSent
	// Refused means a qualified direct refusal of the sole target write
	// establishes that the target remained unchanged. The built-in rule
	// currently requires a direct 63C2 credential response and a direct PIV
	// applet version of 4.2.8 in the same unprotected transaction. A retry
	// counter may still have changed.
	Refused
	// Applied means the operation's complete postcondition was confirmed.
	Applied
)

// Stable identifiers for OperationError.Operation in built-in workflows.
const (
	OperationChangePIN               = "change-pin"
	OperationChangePUK               = "change-puk"
	OperationUnblockPIN              = "unblock-pin"
	OperationReset                   = "reset"
	OperationGenerateKey             = "generate-key"
	OperationImportKey               = "import-key"
	OperationPutData                 = "put-data"
	OperationPutCertificate          = "put-certificate"
	OperationDeleteCertificate       = "delete-certificate"
	OperationStoreGeneratedPublicKey = "store-generated-public-key"
	OperationChangeManagementKey     = "change-management-key"
	OperationDeleteKey               = "delete-key"
	OperationResetSlot               = "reset-slot"
	OperationInitializeToken         = "initialize-token"
	OperationPrepareGenerateKey      = "prepare-generate-key"
	OperationFinalizeGenerateKey     = "finalize-generate-key"
)

// CertificateWriteEvidence identifies an object that may have received the
// intended certificate. Recovery uses a fresh read on the same device to
// verify the expected certificate.
type CertificateWriteEvidence struct {
	Slot   Slot
	Object uint // PIV or vendor data-object tag.
}

// OperationError describes the outcome of one named mutation and preserves its
// original error. Outcome does not establish whether a retry is appropriate.
type OperationError struct {
	// Operation is the stable identifier for the named mutation.
	Operation string
	Outcome   Outcome
	// Stage is diagnostic context and its text can change between releases.
	Stage             string
	Err               error
	CertificateWrites []CertificateWriteEvidence
}

func (e *OperationError) Error() string {
	if e == nil || e.Err == nil {
		return "piv: operation failed"
	}
	return e.Err.Error()
}

func (e *OperationError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// withOperation derives a client that records evidence for a fresh tracker.
func (c *Client) withOperation(tracker *operation.Tracker) *Client {
	if tracker == nil {
		return c
	}
	scoped := c.operationCopy()
	tracker.BindParent(scoped.operationTracker)
	scoped.operationTracker = tracker
	return scoped
}

// withOperationStep derives a client for one logical command. The caller must
// finish using the derived client before finishing the operation.
func (c *Client) withOperationStep(step operation.Step) *Client {
	if c == nil || c.operationTracker == nil {
		return c
	}
	scoped, _ := c.withCommandEvidence(step)
	return scoped
}

func (c *Client) withCommandEvidence(step operation.Step) (*Client, *operation.Command) {
	scoped := c.operationCopy()
	scoped.operationCommand = operation.NewCommand(step)
	if scoped.operationTracker != nil && step.Stage != "" {
		scoped.operationTracker.SetStage(step.Stage)
	}
	return scoped, scoped.operationCommand
}

// confirmOperationFallback records a verified alternative to a rejected
// command, with a rule for the exact direct response that allowed fallback.
func (c *Client) confirmOperationFallback(rule func(operation.CommandEvidence) bool) {
	if c != nil && c.operationCommand != nil {
		c.operationCommand.ConfirmFallback(rule)
	}
}

// finishOperation wraps an operation error with its final evidence.
func finishOperation(tracker *operation.Tracker, err error) error {
	if err == nil || tracker == nil {
		return err
	}
	result := tracker.Result()
	if end, ok := err.(*TransactionEndError); ok && end != nil && end.CallbackSucceeded {
		result.Stage = "end"
	}
	var certificates []CertificateWriteEvidence
	for _, target := range result.CertificateWrites {
		certificates = append(certificates, CertificateWriteEvidence{Slot: Slot(target.Slot), Object: target.Object})
	}
	return &OperationError{
		Operation: result.ID, Outcome: Outcome(result.Outcome), Stage: result.Stage,
		Err: err, CertificateWrites: certificates,
	}
}

func (c *Client) operationCopy() *Client {
	if c == nil {
		return new(Client)
	}
	scoped := *c
	return &scoped
}

// defaultOperationStep supplies role metadata only when the caller did not
// already define the role of this command in a higher-level operation.
func (c *Client) defaultOperationStep(step operation.Step) *Client {
	if c == nil || c.operationCommand != nil {
		return c
	}
	return c.withOperationStep(step)
}

func (c *Client) startOperation(id string) (*Client, *operation.Tracker) {
	tracker := operation.New(id)
	return c.withOperation(tracker), tracker
}
