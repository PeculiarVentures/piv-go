package piv

import "github.com/PeculiarVentures/piv-go/internal/operation"

// Outcome describes the known result of a named operation on the card.
type Outcome uint8

const (
	// Unknown means that evidence of the operation's result is incomplete.
	Unknown Outcome = iota
	// NotSent means that no step capable of a persistent change was transmitted.
	NotSent
	// Refused means a qualified direct refusal proves the target was unchanged.
	Refused
	// Applied means the operation's complete postcondition was confirmed.
	Applied
)

// Stable identifiers for standard PIV mutation methods.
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
	Operation         string
	Outcome           Outcome
	Stage             string
	Err               error
	CertificateWrites []CertificateWriteEvidence
}

func (e *OperationError) Error() string { return e.Err.Error() }
func (e *OperationError) Unwrap() error { return e.Err }

// WithOperation derives a client that records evidence for a fresh operation
// tracker. It is used by built-in adapter implementations.
func (c *Client) WithOperation(tracker *operation.Tracker) *Client {
	scoped := c.operationCopy()
	tracker.BindParent(scoped.operationTracker)
	scoped.operationTracker = tracker
	return scoped
}

// WithOperationStep derives a client for one logical command. It lets built-in
// adapters label a command at its construction site. The caller must finish
// using the derived client before finishing the operation.
func (c *Client) WithOperationStep(step operation.Step) *Client {
	if c == nil || c.operationTracker == nil {
		return c
	}
	scoped := *c
	scoped.operationCommand = operation.NewCommand(step)
	if step.Stage != "" {
		c.operationTracker.SetStage(step.Stage)
	}
	return &scoped
}

// ConfirmOperationFallback records a verified alternative after a rejected
// command created by WithOperationStep. Built-in adapters supply a rule for
// the exact direct response that allowed fallback.
func (c *Client) ConfirmOperationFallback(rule func(operation.CommandEvidence) bool) {
	if c != nil && c.operationCommand != nil {
		c.operationCommand.ConfirmFallback(rule)
	}
}

// FinishOperation wraps an operation error with its final evidence. Built-in
// adapter implementations call this after completing their transaction.
func FinishOperation(tracker *operation.Tracker, err error) error {
	if err == nil {
		return nil
	}
	result := tracker.Result()
	if end, ok := err.(*TransactionEndError); ok && end.CallbackSucceeded {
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
	return c.WithOperationStep(step)
}

func (c *Client) startOperation(id string) (*Client, *operation.Tracker) {
	tracker := operation.New(id)
	return c.WithOperation(tracker), tracker
}
