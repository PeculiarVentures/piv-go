package safenet

import (
	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ReportsOperationOutcome identifies the administrative mutations covered by
// this adapter's operation trackers.
func (a *Adapter) ReportsOperationOutcome(selected adapters.Adapter, operation string) bool {
	switch operation {
	case piv.OperationChangePIN, piv.OperationChangePUK, piv.OperationUnblockPIN, piv.OperationReset, piv.OperationChangeManagementKey, piv.OperationResetSlot:
		return a == selected
	default:
		return false
	}
}
