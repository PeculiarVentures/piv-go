package safenet

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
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
	plan, _, err := a.changeKeyDeletion(session, slot, "")
	return plan, err
}

// DeleteKeyWithResult deletes one SafeNet slot with the vendor reset sequence.
func (a *Adapter) DeleteKeyWithResult(session *adapters.Session, slot piv.Slot) (adapters.KeyDeletionResult, error) {
	_, result, err := a.changeKeyDeletion(session, slot, "delete key")
	return result, err
}

// ApplyPlannedKeyDeletion revalidates and applies a SafeNet reset plan.
func (a *Adapter) ApplyPlannedKeyDeletion(session *adapters.Session, slot piv.Slot, plan adapters.KeyDeletionPlan) (adapters.KeyDeletionResult, error) {
	if plan.Slot != slot {
		return adapters.KeyDeletionResult{}, fmt.Errorf("deletion plan is for slot %s, requested %s: %w", plan.Slot, slot, adapters.ErrKeyDeletionPlanChanged)
	}
	if plan.Strategy != adapters.KeyDeletionVendorReset {
		return adapters.KeyDeletionResult{}, adapters.ErrKeyDeletionPlanChanged
	}
	return a.DeleteKeyWithResult(session, slot)
}

// ResetSlotWithResult uses the same vendor deletion sequence as DeleteKey.
func (a *Adapter) ResetSlotWithResult(session *adapters.Session, slot piv.Slot) (adapters.KeyDeletionResult, error) {
	_, result, err := a.changeKeyDeletion(session, slot, "reset slot")
	return result, err
}

func (a *Adapter) changeKeyDeletion(session *adapters.Session, slot piv.Slot, operation string) (adapters.KeyDeletionPlan, adapters.KeyDeletionResult, error) {
	var plan adapters.KeyDeletionPlan
	var result adapters.KeyDeletionResult
	generationTag, err := generationObjectTag(slot)
	if err != nil {
		return plan, result, err
	}
	err = session.WithTransaction(func(scoped *adapters.Session) error {
		inspection, err := a.inspectSlot(scoped, slot)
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
		if operation == "" {
			return nil
		}
		if err := a.clearSlotForDeletion(scoped, slot, generationTag, inspection, operation); err != nil {
			return err
		}
		result = adapters.KeyDeletionResult{
			Strategy: adapters.KeyDeletionVendorReset, Outcome: adapters.KeyDeletionPhysical, PrivateKeyState: adapters.SlotStateAbsent,
		}
		return nil
	})
	return plan, result, err
}

func (a *Adapter) clearSlotForDeletion(session *adapters.Session, slot piv.Slot, generationTag uint, i slotInspection, operation string) error {
	session.Observe(adapters.LogLevelInfo, a, "delete-slot", "starting SafeNet %s for slot %s", operation, slot)
	if err := session.AuthenticateManagementKey(a); err != nil {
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
		if err := session.Client.DeleteCertificate(slot); err != nil {
			return safeNetWriteError(slot, operation, "clear standard slot object", wrote, err)
		}
		wrote = true
	}
	if i.mirror.CertState != adapters.SlotStateAbsent || i.mirror.PublicKey != nil {
		if err := session.Client.PutData(i.mirrorTag, empty); err != nil {
			return safeNetWriteError(slot, operation, "clear mirror public object", wrote, err)
		}
		wrote = true
	}
	if err := session.Client.PutData(generationTag, iso7816.EncodeTLV(0x7F48, nil)); err != nil {
		if internalutil.CardWriteMayHaveChanged(err) {
			return safeNetMutation(slot, operation, "clear private key", true, err)
		}
		return safeNetWriteError(slot, operation, "clear private key", wrote, err)
	}
	if err := session.Client.PutData(generationTag, iso7816.EncodeTLV(0x7F49, nil)); err != nil {
		return safeNetMutation(slot, operation, "clear generation public object", true, err)
	}
	session.Observe(adapters.LogLevelInfo, a, "delete-slot", "completed SafeNet %s for slot %s", operation, slot)
	return nil
}

var (
	_ adapters.KeyDeletionMutationAdapter = (*Adapter)(nil)
	_ adapters.KeyDeletionResultAdapter   = (*Adapter)(nil)
	_ adapters.SlotResetResultAdapter     = (*Adapter)(nil)
)
