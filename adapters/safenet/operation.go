package safenet

import (
	"context"
	"errors"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/piv"
)

func untrackedMutationError(id string, err error) error {
	// A failed primitive can report its own outcome, but it cannot account for
	// earlier writes in the legacy workflow.
	var child *piv.OperationError
	if !errors.As(err, &child) {
		return err
	}
	return &piv.OperationError{Operation: id, Outcome: piv.Unknown, Stage: child.Stage, Err: err}
}

func authenticateForMutation(session *adapters.Session, adapter *Adapter) error {
	auth := *session
	auth.Client = operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "authentication", Role: operation.Present})
	err := auth.AuthenticateManagementKey(adapter)
	session.ManagementAlgorithm = auth.ManagementAlgorithm
	return err
}

func mutationSession(session *adapters.Session, tracker *operation.Tracker) *adapters.Session {
	if session == nil || session.Client == nil {
		return session
	}
	scoped := *session
	scoped.Client = operationbridge.WithOperation(session.Client, tracker)
	return &scoped
}

// Reserve the entire sequence while keeping the existing PIV and admin applet
// selections. A new SELECT here could clear the caller's authentication.
func withCurrentSelection(session *adapters.Session, tracker *operation.Tracker, run func(*adapters.Session) error) error {
	tracker.SetStage("begin")
	return operationbridge.WithOperation(session.Client, tracker).WithTransaction(context.Background(), func(client *piv.Client) error {
		scoped := session.Clone()
		scoped.Client = client
		return run(scoped)
	})
}
