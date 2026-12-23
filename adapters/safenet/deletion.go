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
	newTracker := operation.New
	if session != nil && isFusionReader(session.ReaderName) {
		newTracker = operation.NewSensitive
	}
	tracker := newTracker(id)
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
	if err := requireSessionClient(session); err != nil {
		return plan, result, err
	}
	fusion := isFusionReader(session.ReaderName)
	retired := piv.IsRetiredSlot(slot)
	if retired && !fusion {
		return plan, result, fmt.Errorf("SafeNet retired slot %s requires a Fusion reader: %w", slot, piv.ErrUnsupportedSlot)
	}
	target, err := fusionSlotForSlot(slot)
	if err != nil {
		return plan, result, err
	}
	if tracker != nil {
		tracker.SetStage("transaction")
	}
	err = session.WithTransaction(func(scoped *adapters.Session) error {
		if retired {
			if err := selectAdminApplet(scoped.Client); err != nil {
				return err
			}
			if err := checkFusionAdminVersion(scoped.Client); err != nil {
				if errors.Is(err, errFusionAdminVersionUnsupported) {
					return fmt.Errorf("%w: %w", err, adapters.ErrUnsupportedToken)
				}
				return err
			}
			metadata, err := readFusionSlotMetadata(scoped.Client, target, "inspect deletion metadata", operation.Read)
			if err != nil {
				return err
			}
			if metadata != target.emptyMetadata() && !metadata.installed() {
				return fmt.Errorf("SafeNet metadata does not establish the status of slot %s", slot)
			}
		}
		if tracker != nil {
			tracker.SetStage("inspect slot")
		}
		inspection, err := a.inspectSlotForDeletion(scoped, target, fusion)
		if err != nil {
			return err
		}
		for _, object := range []struct {
			tag         uint
			stage       string
			description adapters.SlotDescription
		}{
			{inspection.standardTag, "inspect standard slot object", inspection.standard},
			{inspection.mirrorTag, "inspect mirror slot object", inspection.mirror},
		} {
			d := object.description
			allowInvalidCertificateRemoval(&d)
			if d.PublicKeyError != nil && !errors.Is(d.PublicKeyError, piv.ErrPublicKeyConflict) {
				if tracker != nil && fusion {
					tracker.SetStage(object.stage)
				}
				return fmt.Errorf("inspect SafeNet slot %s object %06X: %w", slot, object.tag, d.PublicKeyError)
			}
		}
		plan = adapters.KeyDeletionPlan{Slot: slot, Strategy: adapters.KeyDeletionVendorReset, PrivateKeyState: adapters.SlotStateUnknown}
		if tracker == nil {
			return nil
		}
		if err := a.clearSlotForDeletion(scoped, target, inspection, label); err != nil {
			return err
		}
		if fusion {
			if err := verifyFusionSlotDeletion(scoped.Client, target, label); err != nil {
				return err
			}
		}
		result = adapters.KeyDeletionResult{
			Strategy: adapters.KeyDeletionVendorReset, Outcome: adapters.KeyDeletionPhysical, PrivateKeyState: adapters.SlotStateAbsent,
		}
		tracker.Confirm()
		scoped.Observe(adapters.LogLevelInfo, a, "delete-slot", "completed SafeNet %s for slot %s", label, slot)
		return nil
	})
	return plan, result, err
}

func (a *Adapter) inspectSlotForDeletion(session *adapters.Session, target fusionSlot, fusion bool) (slotInspection, error) {
	if !fusion {
		return a.inspectSlot(session, target.slot, true)
	}
	// A missing-object status from GET RESPONSE cannot justify skipping a
	// required public clear. Inspect both mapped objects with direct proof.
	_, standard, _ := target.inspectPublicObject(session.Client, target.standardTag, "inspect standard slot object")
	_, mirror, _ := target.inspectPublicObject(session.Client, target.mirrorTag, "inspect mirror slot object")
	return slotInspection{fusion: true, standardTag: target.standardTag, mirrorTag: target.mirrorTag, standard: standard, mirror: mirror}, nil
}

func (a *Adapter) clearSlotForDeletion(session *adapters.Session, target fusionSlot, i slotInspection, label string) error {
	slot := target.slot
	session.Observe(adapters.LogLevelInfo, a, "delete-slot", "starting SafeNet %s for slot %s", label, slot)
	if err := authenticateForMutation(session, a); err != nil {
		return fmt.Errorf("authenticate management key: %w", err)
	}
	if !piv.IsRetiredSlot(slot) {
		if err := selectAdminApplet(session.Client); err != nil {
			return err
		}
		if err := readVersion(session.Client); err != nil {
			return err
		}
	}
	write := func(stage string, role operation.Role, tag uint, value []byte) error {
		clear, proof := operationbridge.WithCommandEvidence(session.Client, operation.Step{
			Stage: stage, Role: role, Object: tag, Slot: byte(slot), Required: role == operation.Prepare,
		})
		var err error
		if tag == target.standardTag {
			err = clear.DeleteCertificate(slot)
		} else {
			err = clear.PutData(tag, value)
		}
		if err != nil && i.fusion && role == operation.Prepare {
			return verifyRejectedSafeNetClear(clear, proof, value, true, err)
		}
		if err == nil && i.fusion && !proof.SuccessfulResponse() {
			return errors.New("SafeNet slot clear response is unverified")
		}
		return err
	}
	var wrote bool
	empty := iso7816.EncodeTLV(0x53, nil)
	if i.standard.CertState != adapters.SlotStateAbsent || i.standard.PublicKey != nil {
		const stage = "clear standard slot object"
		if err := write(stage, operation.Prepare, target.standardTag, empty); err != nil {
			return safeNetWriteError(slot, label, stage, wrote, err)
		}
		wrote = true
	}
	if i.mirror.CertState != adapters.SlotStateAbsent || i.mirror.PublicKey != nil {
		const stage = "clear mirror public object"
		if err := write(stage, operation.Prepare, target.mirrorTag, empty); err != nil {
			return safeNetWriteError(slot, label, stage, wrote, err)
		}
		wrote = true
	}
	const privateStage = "clear private key"
	if err := write(privateStage, operation.Target, target.generationTag, iso7816.EncodeTLV(0x7F48, nil)); err != nil {
		if internalutil.CardWriteMayHaveChanged(err) {
			return safeNetMutation(slot, label, privateStage, true, err)
		}
		return safeNetWriteError(slot, label, privateStage, wrote, err)
	}
	const publicStage = "clear generation public object"
	if err := write(publicStage, operation.Target, target.generationTag, iso7816.EncodeTLV(0x7F49, nil)); err != nil {
		return safeNetMutation(slot, label, publicStage, true, err)
	}
	return nil
}

func verifyFusionSlotDeletion(client *piv.Client, target fusionSlot, label string) error {
	const metadataStage = "verify cleared generation metadata"
	metadata, err := readFusionSlotMetadata(client, target, metadataStage, operation.Verify)
	if err != nil {
		return safeNetMutation(target.slot, label, metadataStage, true, err)
	}
	if metadata != target.emptyMetadata() {
		return safeNetMutation(target.slot, label, metadataStage, true, errors.New("SafeNet metadata does not confirm an empty slot"))
	}
	for _, tag := range []uint{target.standardTag, target.mirrorTag} {
		empty, err := verifySafeNetObjectCleared(client, tag, iso7816.EncodeTLV(0x53, nil), true)
		if !empty {
			if err == nil {
				err = errors.New("public object is not empty")
			}
			return safeNetMutation(target.slot, label, "verify cleared object", true, fmt.Errorf("SafeNet public object %06X: %w", tag, err))
		}
	}
	return nil
}

var (
	_ adapters.KeyDeletionMutationAdapter = (*Adapter)(nil)
	_ adapters.KeyDeletionResultAdapter   = (*Adapter)(nil)
	_ adapters.SlotResetResultAdapter     = (*Adapter)(nil)
)
