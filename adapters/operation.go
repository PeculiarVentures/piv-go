package adapters

// OperationOutcomeAdapter is an optional capability for adapters that report
// a complete piv.OperationError for a named mutation through a dispatcher.
type OperationOutcomeAdapter interface {
	// ReportsOperationOutcome returns true if selected is the receiver and
	// its implementations for operation report the whole call. Check selected
	// explicitly so an adapter embedding the receiver does not inherit this
	// guarantee for its own overrides. This method does not access the card.
	ReportsOperationOutcome(selected Adapter, operation string) bool
}
