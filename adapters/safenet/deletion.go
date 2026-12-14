package safenet

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrSlotResetPublicObject was returned by older versions when a reset slot
// still contained a standard certificate or public key template.
//
// Deprecated: ResetSlot now removes the standard object as part of slot reset.
var ErrSlotResetPublicObject = errors.New("standard slot object contains a certificate or public key template")

// DeleteKey removes the selected private key, its certificate and public data.
func (a *Adapter) DeleteKey(session *adapters.Session, slot piv.Slot) error {
	_, err := a.DeleteKeyWithResult(session, slot)
	return err
}

// ResetSlot removes the selected private key, its certificate and public data.
func (a *Adapter) ResetSlot(session *adapters.Session, slot piv.Slot) error {
	_, err := a.ResetSlotWithResult(session, slot)
	return err
}

// KeyDeletionNeeded reports whether the explicit SafeNet slot reset is needed.
func (a *Adapter) KeyDeletionNeeded(session *adapters.Session, slot piv.Slot) (bool, error) {
	plan, err := a.PlanKeyDeletion(session, slot)
	return plan.Needed(), err
}

// ApplyKeyDeletion applies the SafeNet slot reset and reports completed writes.
func (a *Adapter) ApplyKeyDeletion(session *adapters.Session, slot piv.Slot) (bool, error) {
	result, err := a.DeleteKeyWithResult(session, slot)
	return result.Changed(), err
}

// PlanKeyDeletion checks both public objects and reports the vendor strategy.
// Public objects alone cannot establish whether the private key is absent.
func (a *Adapter) PlanKeyDeletion(session *adapters.Session, slot piv.Slot) (adapters.KeyDeletionPlan, error) {
	plan, _, err := a.changeKeyDeletion(session, slot, "", nil)
	return plan, err
}

// DeleteKeyWithResult deletes one SafeNet slot with the vendor reset sequence.
func (a *Adapter) DeleteKeyWithResult(session *adapters.Session, slot piv.Slot) (adapters.KeyDeletionResult, error) {
	return a.applyKeyDeletion(session, slot, piv.OperationDeleteKey, "delete key", nil)
}

// ApplyPlannedKeyDeletion revalidates and applies a SafeNet reset plan.
func (a *Adapter) ApplyPlannedKeyDeletion(session *adapters.Session, slot piv.Slot, plan adapters.KeyDeletionPlan) (adapters.KeyDeletionResult, error) {
	return a.applyKeyDeletion(session, slot, piv.OperationDeleteKey, "delete key", &plan)
}

// ResetSlotWithResult uses the same vendor deletion sequence as DeleteKey.
func (a *Adapter) ResetSlotWithResult(session *adapters.Session, slot piv.Slot) (adapters.KeyDeletionResult, error) {
	return a.applyKeyDeletion(session, slot, piv.OperationResetSlot, "reset slot", nil)
}

func (a *Adapter) applyKeyDeletion(session *adapters.Session, slot piv.Slot, id, label string, plan *adapters.KeyDeletionPlan) (_ adapters.KeyDeletionResult, err error) {
	tracker := operation.New(id)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()
	if plan != nil {
		if plan.Slot != slot {
			return adapters.KeyDeletionResult{}, fmt.Errorf("deletion plan is for slot %s, requested %s: %w", plan.Slot, slot, adapters.ErrKeyDeletionPlanChanged)
		}
		if plan.Strategy != adapters.KeyDeletionVendorReset {
			return adapters.KeyDeletionResult{}, adapters.ErrKeyDeletionPlanChanged
		}
	}
	_, result, err := a.changeKeyDeletion(mutationSession(session, tracker), slot, label, tracker)
	return result, err
}

func (a *Adapter) changeKeyDeletion(session *adapters.Session, slot piv.Slot, label string, tracker *operation.Tracker) (adapters.KeyDeletionPlan, adapters.KeyDeletionResult, error) {
	var plan adapters.KeyDeletionPlan
	var result adapters.KeyDeletionResult
	generationTag, err := generationObjectTag(slot)
	if err != nil {
		return plan, result, err
	}
	if tracker != nil {
		tracker.SetStage("transaction")
	}
	err = session.WithTransaction(func(scoped *adapters.Session) error {
		if tracker != nil {
			tracker.SetStage("inspect slot")
		}
		inspection, err := a.inspectSlot(scoped, slot, true)
		if err != nil {
			return err
		}
		for _, object := range []struct {
			tag         uint
			description adapters.SlotDescription
		}{{inspection.standardTag, inspection.standard}, {inspection.mirrorTag, inspection.mirror}} {
			d := object.description
			allowInvalidCertificateRemoval(&d)
			if d.PublicKeyError != nil && !errors.Is(d.PublicKeyError, piv.ErrPublicKeyConflict) {
				return fmt.Errorf("inspect SafeNet slot %s object %06X: %w", slot, object.tag, d.PublicKeyError)
			}
		}
		plan = adapters.KeyDeletionPlan{Slot: slot, Strategy: adapters.KeyDeletionVendorReset, PrivateKeyState: adapters.SlotStateUnknown}
		if tracker == nil {
			return nil
		}
		if err := a.clearSlotForDeletion(scoped, slot, generationTag, inspection, label); err != nil {
			return err
		}
		result = adapters.KeyDeletionResult{
			Strategy: adapters.KeyDeletionVendorReset, Outcome: adapters.KeyDeletionPhysical, PrivateKeyState: adapters.SlotStateAbsent,
		}
		tracker.Confirm()
		return nil
	})
	return plan, result, err
}

func (a *Adapter) clearSlotForDeletion(session *adapters.Session, slot piv.Slot, generationTag uint, i slotInspection, label string) error {
	session.Observe(adapters.LogLevelInfo, a, "delete-slot", "starting SafeNet %s for slot %s", label, slot)
	if err := authenticateForMutation(session, a); err != nil {
		return fmt.Errorf("authenticate management key: %w", err)
	}
	if err := selectAdminApplet(session.Client); err != nil {
		return err
	}
	if err := readVersion(session.Client); err != nil {
		return err
	}
	var wrote bool
	empty := iso7816.EncodeTLV(0x53, nil)
	if i.standard.CertState != adapters.SlotStateAbsent || i.standard.PublicKey != nil {
		clear := operationbridge.WithOperationStep(session.Client, operation.Step{
			Stage: "clear standard slot object", Role: operation.Prepare, Object: i.standardTag, Slot: byte(slot), Required: true,
		})
		if err := clear.DeleteCertificate(slot); err != nil {
			return safeNetWriteError(slot, label, "clear standard slot object", wrote, err)
		}
		wrote = true
	}
	if i.mirror.CertState != adapters.SlotStateAbsent || i.mirror.PublicKey != nil {
		clear := operationbridge.WithOperationStep(session.Client, operation.Step{
			Stage: "clear mirror public object", Role: operation.Prepare, Object: i.mirrorTag, Slot: byte(slot), Required: true,
		})
		if err := clear.PutData(i.mirrorTag, empty); err != nil {
			return safeNetWriteError(slot, label, "clear mirror public object", wrote, err)
		}
		wrote = true
	}
	clearPrivate := operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "clear private key", Role: operation.Target, Object: generationTag, Slot: byte(slot)})
	if err := clearPrivate.PutData(generationTag, iso7816.EncodeTLV(0x7F48, nil)); err != nil {
		if internalutil.CardWriteMayHaveChanged(err) {
			return safeNetMutation(slot, label, "clear private key", true, err)
		}
		return safeNetWriteError(slot, label, "clear private key", wrote, err)
	}
	clearPublic := operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "clear generation public object", Role: operation.Target, Object: generationTag, Slot: byte(slot)})
	if err := clearPublic.PutData(generationTag, iso7816.EncodeTLV(0x7F49, nil)); err != nil {
		return safeNetMutation(slot, label, "clear generation public object", true, err)
	}
	session.Observe(adapters.LogLevelInfo, a, "delete-slot", "completed SafeNet %s for slot %s", label, slot)
	return nil
}

var (
	_ adapters.KeyDeletionMutationAdapter = (*Adapter)(nil)
	_ adapters.KeyDeletionResultAdapter   = (*Adapter)(nil)
	_ adapters.SlotResetResultAdapter     = (*Adapter)(nil)
)
