package yubikey

import (
	"context"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	operationChangeManagementKey = "change-management-key"
	operationDeleteKey           = "delete-key"
)

func trackSession(session *adapters.Session, tracker *operation.Tracker) *adapters.Session {
	tracked := session.Clone()
	if tracked != nil && tracked.Client != nil {
		tracked.Client = tracked.Client.WithOperation(tracker)
	}
	return tracked
}

func withSelectedPIV(session *adapters.Session, tracker *operation.Tracker, run func(*adapters.Session) error) error {
	tracker.SetStage("begin")
	return session.Client.WithOperation(tracker).WithTransaction(context.Background(), func(client *piv.Client) error {
		scoped := session.Clone()
		scoped.Client = client
		return run(scoped)
	})
}

func slotStep(client *piv.Client, role operation.Role, stage string, slot piv.Slot, object uint) *piv.Client {
	return client.WithOperationStep(operation.Step{Role: role, Stage: stage, Slot: byte(slot), Object: object})
}

func certificateObjectStep(client *piv.Client, role operation.Role, stage string, slot piv.Slot) *piv.Client {
	// The enclosing mutation has already validated the slot.
	tag, _ := piv.ObjectIDForSlot(slot)
	return slotStep(client, role, stage, slot, tag)
}
