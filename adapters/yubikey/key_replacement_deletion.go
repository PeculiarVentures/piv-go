package yubikey

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrKeyReplacementStorageUnavailable reports that the card cannot store
// a fingerprint marker for a metadata-observable replacement.
var ErrKeyReplacementStorageUnavailable = errors.New("standalone key replacement marker storage is unavailable")

// ErrKeyReplacementRequiresInspection reports that a certificate change would
// overwrite or clear the slot's key replacement marker.
var ErrKeyReplacementRequiresInspection = errors.New("previous key replacement requires inspection before another replacement")

// ErrKeyReplacementPublicEvidenceUnavailable was returned when a slot had no
// readable key metadata, certificate key or template.
//
// Deprecated: replacement deletion can proceed without a public key record.
var ErrKeyReplacementPublicEvidenceUnavailable = errors.New("key replacement requires readable public evidence when private-key state is unknown")

const (
	keyReplacementOperation          = "delete key by replacement"
	keyReplacementMarkerVersion      = "piv-go:key-replacement:1"
	replacementPending          byte = 1
	replacementVerified         byte = 2
	replacementAcknowledged     byte = 3
)

type replacementMarker struct {
	kind        byte
	fingerprint [sha256.Size]byte
}

// The marker shares the qualified standalone object with regular managed
// public keys, but has no public-key template. Require an exact, slot-bound
// format so a foreign record or unknown version stays untouched.
func parseReplacementMarker(slot piv.Slot, data []byte) replacementMarker {
	outer, err := iso7816.ParseAllTLV(data)
	if err != nil || len(outer) != 1 || outer[0].Tag != 0x53 {
		return replacementMarker{}
	}
	inner, err := iso7816.ParseAllTLV(outer[0].Value)
	if err != nil || len(inner) != 1 || inner[0].Tag != 0x81 {
		return replacementMarker{}
	}
	prefix := []byte(keyReplacementMarkerVersion)
	value := inner[0].Value
	if len(value) < len(prefix)+2 || !bytes.HasPrefix(value, prefix) || value[len(prefix)] != byte(slot) {
		return replacementMarker{}
	}
	kind, rest := value[len(prefix)+1], value[len(prefix)+2:]
	switch {
	case (kind == replacementPending || kind == replacementAcknowledged) && len(rest) == 0:
		return replacementMarker{kind: kind}
	case kind == replacementVerified && len(rest) == sha256.Size:
		return replacementMarker{kind: kind, fingerprint: [sha256.Size]byte(rest)}
	default:
		return replacementMarker{}
	}
}

func (m replacementMarker) encode(slot piv.Slot) []byte {
	value := append([]byte(keyReplacementMarkerVersion), byte(slot), m.kind)
	if m.kind == replacementVerified {
		value = append(value, m.fingerprint[:]...)
	}
	return iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x81, value))
}

func replacementFingerprint(algorithm byte, key crypto.PublicKey) ([sha256.Size]byte, error) {
	data, err := piv.EncodePublicKeyObject(algorithm, key)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(data), nil
}

func (m replacementMarker) matches(metadata yubiKeySlotMetadata, metaErr error) bool {
	if m.kind != replacementVerified || metaErr != nil || metadata.Algorithm != piv.AlgECCP256 || metadata.PublicKey == nil {
		return false
	}
	fingerprint, err := replacementFingerprint(metadata.Algorithm, metadata.PublicKey)
	return err == nil && fingerprint == m.fingerprint
}

type replacementDeletion struct {
	plan                  adapters.KeyDeletionReplacementPlan
	previousFingerprint   [sha256.Size]byte
	metadataSupported     bool
	standaloneUnavailable error
	resume                bool
	clearStandard         bool
	clearStandalone       bool
}

func (d replacementDeletion) lacksMetadataPublicKey() bool {
	return d.metadataSupported && !d.plan.IdentityObservable
}

func planReplacementDeletion(session *adapters.Session, slot piv.Slot, metadata yubiKeySlotMetadata, metaErr error, inspection slotInspection, deletion keyDeletion) (replacementDeletion, error) {
	replacement := replacementDeletion{
		metadataSupported:     metaErr == nil,
		standaloneUnavailable: inspection.standaloneUnavailable,
		resume:                inspection.replacement.matches(metadata, metaErr),
		clearStandard:         deletion.clearStandard,
		clearStandalone:       deletion.clearStandalone,
	}
	replacement.plan.IdentityObservable = metaErr == nil && metadata.PublicKey != nil
	replacement.plan.AlreadyLogical = replacement.resume && replacementStandardEmpty(inspection.standard)
	replacement.plan.MarkerStorageUnavailable = replacement.metadataSupported && replacement.standaloneUnavailable != nil
	if replacement.plan.IdentityObservable {
		fingerprint, err := replacementFingerprint(metadata.Algorithm, metadata.PublicKey)
		if err != nil {
			return replacementDeletion{}, err
		}
		replacement.previousFingerprint = fingerprint
	}

	// The serial lookup may use OTP on applets without PIV GET SERIAL. The
	// serial binds the plan to the card; firmware plays no part in the digest.
	serial, err := serialNumberForSelectedPIV(session)
	if err != nil {
		return replacementDeletion{}, fmt.Errorf("identify YubiKey for deletion plan in slot %s: %w", slot, err)
	}
	snapshot := iso7816.EncodeTLV(0x01, serial)
	snapshot = append(snapshot, iso7816.EncodeTLV(0x02, []byte{byte(slot), metadata.Algorithm, metadata.PINPolicy, metadata.TouchPolicy})...)
	// This token represents a plan that explicitly authorizes replacement.
	snapshot = append(snapshot, iso7816.EncodeTLV(0x03, []byte("allow-replacement"))...)
	if replacement.plan.IdentityObservable {
		snapshot = append(snapshot, iso7816.EncodeTLV(0x04, replacement.previousFingerprint[:])...)
	}
	snapshot = append(snapshot, iso7816.EncodeTLV(0x05, inspection.standardData)...)
	snapshot = append(snapshot, iso7816.EncodeTLV(0x06, inspection.standaloneData)...)
	if replacement.standaloneUnavailable != nil {
		snapshot = append(snapshot, iso7816.EncodeTLV(0x07, nil)...)
	}
	if metadata.Generated {
		snapshot = append(snapshot, iso7816.EncodeTLV(0x08, nil)...)
	}
	replacement.plan.RecheckToken = sha256.Sum256(snapshot)
	return replacement, nil
}

func (d replacementDeletion) result(outcome adapters.KeyDeletionOutcome) adapters.KeyDeletionResult {
	return adapters.KeyDeletionResult{
		Strategy:        adapters.KeyDeletionReplacement,
		Outcome:         outcome,
		PrivateKeyState: adapters.SlotStatePresent,
	}
}

func applyReplacementDeletion(client *piv.Client, slot piv.Slot, tag uint, deletion replacementDeletion) (adapters.KeyDeletionResult, error) {
	outcome := adapters.KeyDeletionReplaced
	if deletion.metadataSupported {
		outcome = adapters.KeyDeletionLogical
	}
	if !deletion.resume {
		if deletion.plan.MarkerStorageUnavailable {
			return adapters.KeyDeletionResult{}, fmt.Errorf("%w: %w", ErrKeyReplacementStorageUnavailable, deletion.standaloneUnavailable)
		}
		const generateStage = "generate replacement key"
		key, err := slotStep(client, operation.Target, generateStage, slot, 0).GenerateKeyPair(slot, piv.AlgECCP256)
		if err != nil {
			if keyCommandMayHaveChanged(err) {
				return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, generateStage, true, err)
			}
			return adapters.KeyDeletionResult{}, fmt.Errorf("%s in slot %s: %w", generateStage, slot, err)
		}
		if deletion.metadataSupported {
			if err := persistReplacementMarker(client, slot, tag, key, deletion.previousFingerprint); err != nil {
				return adapters.KeyDeletionResult{}, err
			}
		}
	}
	if deletion.clearStandard {
		if err := certificateObjectStep(client, operation.Target, "clear previous certificate", slot).DeleteCertificate(slot); err != nil {
			return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "clear previous certificate", true, err)
		}
		empty, err := inspectReplacementStandard(
			certificateObjectStep(client, operation.Verify, "verify previous certificate and public data were cleared", slot), slot)
		if err == nil && !empty {
			err = errors.New("standard slot object still contains public data")
		}
		if err != nil {
			return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "verify previous certificate and public data were cleared", true, err)
		}
	}
	if deletion.clearStandalone && !deletion.metadataSupported {
		if err := slotStep(client, operation.Target, "clear standalone public object", slot, tag).
			PutData(tag, iso7816.EncodeTLV(0x53, nil)); err != nil {
			return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "clear standalone public object", true, err)
		}
		if err := verifyClearedStandalone(slotStep(client, operation.Verify, "verify standalone public object was cleared", slot, tag), tag); err != nil {
			return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "verify standalone public object was cleared", true, err)
		}
	}
	return deletion.result(outcome), nil
}

func persistReplacementMarker(client *piv.Client, slot piv.Slot, tag uint, key crypto.PublicKey, previousFingerprint [sha256.Size]byte) error {
	fingerprint, err := replacementFingerprint(piv.AlgECCP256, key)
	if err != nil {
		return mutationError(slot, keyReplacementOperation, "fingerprint replacement key", true, err)
	}
	metadata, err := verifySlotMetadata(client, slot, "verify replacement key metadata")
	if err != nil {
		return mutationError(slot, keyReplacementOperation, "verify replacement key metadata", true, err)
	}
	marker := replacementMarker{kind: replacementVerified, fingerprint: fingerprint}
	if fingerprint == previousFingerprint || !marker.matches(metadata, nil) {
		return mutationError(slot, keyReplacementOperation, "verify replacement key metadata", true, piv.ErrPublicKeyConflict)
	}
	data := marker.encode(slot)
	if err := slotStep(client, operation.Prepare, "persist replacement marker", slot, tag).PutData(tag, data); err != nil {
		if isNotFound(err) || isStandaloneUnsupported(err) {
			err = fmt.Errorf("%w: %w", ErrKeyReplacementStorageUnavailable, err)
		}
		return mutationError(slot, keyReplacementOperation, "persist replacement marker", true, err)
	}
	if err := verifyReplacementStorage(client, "verify replacement marker", slot, tag, data, false); err != nil {
		return mutationError(slot, keyReplacementOperation, "verify replacement marker", true, err)
	}
	return nil
}

func readReplacementMarker(client *piv.Client, slot piv.Slot) (replacementMarker, error) {
	tag, err := PublicKeyObjectID(slot)
	if err != nil {
		return replacementMarker{}, err
	}
	data, err := client.GetData(tag)
	if isNotFound(err) || isStandaloneUnsupported(err) {
		return replacementMarker{}, nil
	}
	if err != nil {
		return replacementMarker{}, err
	}
	return parseReplacementMarker(slot, data), nil
}

func replacementStandardEmpty(standard adapters.SlotDescription) bool {
	return standard.CertState == adapters.SlotStateAbsent && standard.PublicKey == nil && standard.PublicKeyError == nil
}

func inspectReplacementStandard(client *piv.Client, slot piv.Slot) (bool, error) {
	tag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return false, err
	}
	data, readErr := client.GetData(tag)
	if _, direct := piv.CommandResponseStatus(readErr); readErr != nil && !direct {
		return false, readErr
	}
	standard := adapterslots.DescribeDataObject(data, readErr)
	return replacementStandardEmpty(standard), standard.PublicKeyError
}

func verifyClearedStandalone(client *piv.Client, tag uint) error {
	data, err := client.GetData(tag)
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return err
	}
	if _, err := piv.ParseManagedPublicKeyObject(data); errors.Is(err, piv.ErrPublicKeyNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	return errors.New("standalone slot object still contains public data")
}

func verifyReplacementStorage(client *piv.Client, stage string, slot piv.Slot, tag uint, want []byte, allowAbsent bool) error {
	read, proof := operationbridge.WithCommandEvidence(client, operation.Step{
		Role: operation.Verify, Stage: stage, Slot: byte(slot), Object: tag, Required: true,
	})
	got, err := read.GetData(tag)
	if err != nil {
		if allowAbsent && isNotFound(err) {
			// Keep the legacy result for opaque transports. Only an attested
			// absence can satisfy the required read in the operation tracker.
			proof.ConfirmFallback(func(e operation.CommandEvidence) bool {
				return e.Header == [4]byte{0, 0xCB, 0x3F, 0xFF} &&
					(e.Status == iso7816.SwFileNotFound || e.Status == iso7816.SwReferencedDataNotFound)
			})
			return nil
		}
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("standalone slot object %06X differs from its last write", tag)
	}
	return nil
}
