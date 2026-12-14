package yubikey

import (
	"context"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/piv"
)

// trackSession binds the tracker before transaction acquisition. Session.WithTransaction
// copies the credentials when it creates the isolated callback session.
func trackSession(session *adapters.Session, tracker *operation.Tracker) *adapters.Session {
	if session == nil || session.Client == nil {
		return session
	}
	tracked := *session
	tracked.Client = operationbridge.WithOperation(tracked.Client, tracker)
	return &tracked
}

func withSelectedPIV(session *adapters.Session, tracker *operation.Tracker, run func(*adapters.Session) error) error {
	tracker.SetStage("begin")
	return operationbridge.WithOperation(session.Client, tracker).WithTransaction(context.Background(), func(client *piv.Client) error {
		scoped := session.Clone()
		scoped.Client = client
		return run(scoped)
	})
}

func slotStep(client *piv.Client, role operation.Role, stage string, slot piv.Slot, object uint) *piv.Client {
	return operationbridge.WithOperationStep(client, operation.Step{Role: role, Stage: stage, Slot: byte(slot), Object: object})
}

func certificateObjectStep(client *piv.Client, role operation.Role, stage string, slot piv.Slot) *piv.Client {
	// The enclosing mutation has already validated the slot.
	tag, _ := piv.ObjectIDForSlot(slot)
	return slotStep(client, role, stage, slot, tag)
}
