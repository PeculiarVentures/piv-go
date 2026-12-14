// Package operationbridge lets built-in adapters use the private client
// operations that record APDU evidence.
package operationbridge

import "github.com/PeculiarVentures/piv-go/internal/operation"

// ClientAccess is implemented by piv.Client's private operations.
type ClientAccess[C any] struct {
	WithOperation            func(C, *operation.Tracker) C
	WithOperationStep        func(C, operation.Step) C
	WithCommandEvidence      func(C, operation.Step) (C, *operation.Command)
	ConfirmOperationFallback func(C, func(operation.CommandEvidence) bool)
}

var clientAccess any
var finishOperation func(*operation.Tracker, error) error

// RegisterClient is called once by package piv during initialization. Adapters
// import piv, so its initialization runs before they use the bridge.
func RegisterClient[C any](access ClientAccess[C], finish func(*operation.Tracker, error) error) {
	clientAccess = access
	finishOperation = finish
}

func WithOperation[C any](client C, tracker *operation.Tracker) C {
	return clientAccess.(ClientAccess[C]).WithOperation(client, tracker)
}

func WithOperationStep[C any](client C, step operation.Step) C {
	return clientAccess.(ClientAccess[C]).WithOperationStep(client, step)
}

// WithCommandEvidence scopes the client to one logical command, recording
// proof even if no operation tracker is attached to the client.
func WithCommandEvidence[C any](client C, step operation.Step) (C, *operation.Command) {
	return clientAccess.(ClientAccess[C]).WithCommandEvidence(client, step)
}

func ConfirmOperationFallback[C any](client C, rule func(operation.CommandEvidence) bool) {
	clientAccess.(ClientAccess[C]).ConfirmOperationFallback(client, rule)
}

func FinishOperation(tracker *operation.Tracker, err error) error {
	return finishOperation(tracker, err)
}
