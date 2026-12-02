package yubikey

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrKeyReplacementStorageUnavailable reports that the card cannot reserve
// an owned standalone slot object for safe replacement.
var ErrKeyReplacementStorageUnavailable = errors.New("standalone key replacement marker storage is unavailable")

// ErrKeyReplacementRequiresInspection reports that a previous replacement
// prevents safe automatic repetition.
var ErrKeyReplacementRequiresInspection = errors.New("previous key replacement requires inspection before another replacement")

// ErrKeyReplacementPublicEvidenceUnavailable reports that a slot without
// readable key metadata has neither a readable certificate key nor a template.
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
	plan                adapters.KeyDeletionReplacementPlan
	previousFingerprint [sha256.Size]byte
	clearStandard       bool
}

func (a *Adapter) inspectReplacementDeletion(session *adapters.Session, slot piv.Slot, version string, metadata yubiKeySlotMetadata, metaErr error, inspection slotInspection, clearStandard bool) (replacementDeletion, error) {
	const algorithm = piv.AlgECCP256
	deletion := replacementDeletion{clearStandard: clearStandard}
	if err := piv.ValidateKeyGeneration(slot, algorithm, piv.PinPolicyDefault, piv.TouchPolicyDefault); err != nil {
		return deletion, err
	}
	// NEO reports applet version 1.x or device version 3.x. Neither
	// supports retired key slots. P-256 with default policies is supported
	// in those slots starting with YubiKey 4.
	firmware, err := parseFirmwareVersion(version)
	if err != nil {
		return deletion, err
	}
	switch firmware[0] {
	case 1:
		otp, err := a.OTPStatusVersion(session)
		if err != nil {
			return deletion, fmt.Errorf("identify NEO device firmware for key replacement: %w", err)
		}
		parts, err := parseFirmwareVersion(otp)
		if err != nil || parts[0] != 3 {
			return deletion, fmt.Errorf("PIV applet %s and OTP version %s do not identify a NEO: %w", version, otp, ErrCapabilityUnknown)
		}
	case 3, 4, 5:
	default:
		return deletion, fmt.Errorf("PIV applet %s: %w", version, ErrCapabilityUnknown)
	}
	if piv.IsRetiredSlot(slot) && firmware[0] < 4 {
		return deletion, fmt.Errorf("%w: retired slots require firmware 4.0 or later (reported version %s)", ErrKeyMutationUnsupported, version)
	}
	if inspection.standaloneUnavailable != nil {
		return deletion, fmt.Errorf("%w: %w", ErrKeyReplacementStorageUnavailable, inspection.standaloneUnavailable)
	}
	deletion.plan.IdentityObservable = metaErr == nil && metadata.PublicKey != nil
	switch {
	case inspection.replacement.kind == replacementPending:
		return deletion, mutationError(slot, keyReplacementOperation, "recover unfinished replacement", true, ErrKeyReplacementRequiresInspection)
	case inspection.replacement.kind == replacementAcknowledged ||
		inspection.replacement.kind == replacementVerified && !deletion.plan.IdentityObservable:
		return deletion, fmt.Errorf("slot %s: %w", slot, ErrKeyReplacementRequiresInspection)
	case !deletion.plan.IdentityObservable && !isMetadataUnsupported(metaErr):
		return deletion, fmt.Errorf("slot %s metadata omitted the current public key: %w", slot, adapters.ErrKeyDeletionStateUnknown)
	case !deletion.plan.IdentityObservable && inspection.standard.PublicKey == nil && inspection.standalone.PublicKey == nil:
		return deletion, fmt.Errorf("slot %s: %w", slot, ErrKeyReplacementPublicEvidenceUnavailable)
	}
	if deletion.plan.IdentityObservable {
		fingerprint, err := replacementFingerprint(metadata.Algorithm, metadata.PublicKey)
		if err != nil {
			return deletion, err
		}
		deletion.previousFingerprint = fingerprint
		deletion.plan.AlreadyLogical = inspection.description.ReplacementKeyPresent
	}
	serial, err := serialNumberForSelectedPIV(session)
	if err != nil {
		return deletion, fmt.Errorf("identify YubiKey for planned replacement in slot %s: %w", slot, err)
	}
	// Length-delimit the observations. Recheck both writable objects as well
	// as the card identity and, where available, the private key fingerprint.
	snapshot := iso7816.EncodeTLV(0x01, serial)
	snapshot = append(snapshot, iso7816.EncodeTLV(0x02, []byte{byte(slot), metadata.Algorithm, metadata.PINPolicy, metadata.TouchPolicy})...)
	snapshot = append(snapshot, iso7816.EncodeTLV(0x03, []byte(version))...)
	if deletion.plan.IdentityObservable {
		snapshot = append(snapshot, iso7816.EncodeTLV(0x04, deletion.previousFingerprint[:])...)
	}
	snapshot = append(snapshot, iso7816.EncodeTLV(0x05, inspection.standardData)...)
	snapshot = append(snapshot, iso7816.EncodeTLV(0x06, inspection.standaloneData)...)
	deletion.plan.RecheckToken = sha256.Sum256(snapshot)
	return deletion, nil
}

func (a *Adapter) applyReplacementDeletion(session *adapters.Session, slot piv.Slot, tag uint, deletion replacementDeletion) (adapters.KeyDeletionResult, error) {
	result := adapters.KeyDeletionResult{Strategy: adapters.KeyDeletionReplacement, PrivateKeyState: adapters.SlotStatePresent}
	if deletion.plan.AlreadyLogical {
		result.Outcome = adapters.KeyDeletionAlreadyLogical
		return result, nil
	}

	intent := replacementMarker{kind: replacementPending}
	storage := replacementPublicStorage{tag: tag}
	preparation := keyReplacementPreparation{
		standaloneData: intent.encode(slot), clearStandard: deletion.clearStandard, verifyMarker: true,
	}
	if _, err := a.startKeyReplacement(session, slot, keyReplacementOperation, storage, preparation); err != nil {
		return adapters.KeyDeletionResult{}, err
	}

	session.Observe(adapters.LogLevelDebug, a, "delete-key", "generating a P-256 replacement key in %s", slot)
	key, err := session.Client.GenerateKeyPair(slot, piv.AlgECCP256)
	if err != nil {
		return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "generate replacement key", true, err)
	}

	final := replacementMarker{kind: replacementAcknowledged}
	outcome := adapters.KeyDeletionReplaced
	if deletion.plan.IdentityObservable {
		fingerprint, err := replacementFingerprint(piv.AlgECCP256, key)
		if err != nil {
			return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "fingerprint replacement key", true, err)
		}
		metadata, err := readSlotMetadata(session.Client, slot)
		if err != nil {
			return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "verify replacement key metadata", true, err)
		}
		final = replacementMarker{kind: replacementVerified, fingerprint: fingerprint}
		if fingerprint == deletion.previousFingerprint || !final.matches(metadata, nil) {
			return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "verify replacement key metadata", true, piv.ErrPublicKeyConflict)
		}
		outcome = adapters.KeyDeletionLogical
	}
	finalData := final.encode(slot)
	if err := session.Client.PutData(tag, finalData); err != nil {
		return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "persist replacement marker", true, err)
	}
	if err := verifyReplacementStorage(session.Client, tag, finalData); err != nil {
		return adapters.KeyDeletionResult{}, mutationError(slot, keyReplacementOperation, "verify replacement marker", true, err)
	}
	result.Outcome = outcome
	return result, nil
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
	standard := adapterslots.DescribeDataObject(data, readErr)
	return replacementStandardEmpty(standard), standard.PublicKeyError
}

func verifyReplacementStorage(client *piv.Client, tag uint, want []byte) error {
	got, err := client.GetData(tag)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("standalone slot object %06X differs from its last write", tag)
	}
	return nil
}
