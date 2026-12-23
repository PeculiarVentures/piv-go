package safenet

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrImportTargetUnsupported indicates an import outside the supported Fusion profile.
var ErrImportTargetUnsupported = errors.New("safenet: unsupported Fusion key import target")

// ErrImportSlotNotEmpty indicates that the target slot contains key or public data.
var ErrImportSlotNotEmpty = errors.New("safenet: Fusion import slot is occupied")

// ErrImportSlotStateUnknown indicates that the adapter could not verify the slot is empty.
var ErrImportSlotStateUnknown = errors.New("safenet: cannot verify that the Fusion import slot is empty")

// ValidateImportTarget checks the reader name, slot, algorithm, and policies
// without using card I/O or requiring management credentials.
func (a *Adapter) ValidateImportTarget(session *adapters.Session, slot piv.Slot, algorithm, pinPolicy, touchPolicy byte) error {
	_, err := validateImportTarget(session, slot, algorithm, pinPolicy, touchPolicy)
	return err
}

func validateImportTarget(session *adapters.Session, slot piv.Slot, algorithm, pinPolicy, touchPolicy byte) (fusionImportTarget, error) {
	if err := requireSessionReaderName(session); err != nil {
		return fusionImportTarget{}, fmt.Errorf("%w: %w", ErrImportTargetUnsupported, err)
	}
	if !isFusionReader(session.ReaderName) {
		return fusionImportTarget{}, fmt.Errorf("%w: a SafeNet eToken Fusion reader is required", ErrImportTargetUnsupported)
	}
	switch algorithm {
	case piv.AlgECCP256, piv.AlgECCP384, piv.AlgRSA2048, piv.AlgRSA3072:
	default:
		return fusionImportTarget{}, fmt.Errorf("%w: algorithm %02X is unsupported", ErrImportTargetUnsupported, algorithm)
	}
	if pinPolicy != piv.PinPolicyDefault || touchPolicy != piv.TouchPolicyDefault {
		return fusionImportTarget{}, fmt.Errorf("%w: default PIN and touch policies are required", ErrImportTargetUnsupported)
	}
	target, err := fusionImportTargetForSlot(slot)
	if err != nil {
		return fusionImportTarget{}, fmt.Errorf("%w: %w", ErrImportTargetUnsupported, err)
	}
	return target, nil
}

// ValidateImportKey checks the import target and private key without using
// card I/O, requiring management credentials, or modifying the key.
func (a *Adapter) ValidateImportKey(session *adapters.Session, slot piv.Slot, algorithm byte, privateKey crypto.PrivateKey, pinPolicy, touchPolicy byte) error {
	if err := a.ValidateImportTarget(session, slot, algorithm, pinPolicy, touchPolicy); err != nil {
		return err
	}
	_, err := validatedImportKey(algorithm, privateKey)
	return err
}

// ImportKey imports a private key into an empty primary or retired PIV slot
// on Fusion using the v4.00 admin profile. It writes the vendor key components
// and verifies the import metadata and public mirror in one transaction. If a
// write is interrupted, inspect the slot before attempting another import.
//
// The transport must provide piv.DirectAPDUCard evidence. Built-in APDU
// logging suppresses the import exchange. Custom transports and wrappers
// must protect management authentication and private component payloads.
func (a *Adapter) ImportKey(session *adapters.Session, slot piv.Slot, algorithm byte, privateKey crypto.PrivateKey, pinPolicy, touchPolicy byte) (err error) {
	tracker := operation.NewSensitive(piv.OperationImportKey)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()

	target, err := validateImportTarget(session, slot, algorithm, pinPolicy, touchPolicy)
	if err != nil {
		return err
	}
	if err := requireSessionClient(session); err != nil {
		return err
	}
	if (session.ManagementAlgorithm != 0 && session.ManagementAlgorithm != piv.AlgAES128) || len(session.ManagementKey) != 16 {
		return errors.New("safenet: Fusion key import requires a 16-byte AES-128 management key")
	}
	key, err := validatedImportKey(algorithm, privateKey)
	if err != nil {
		return err
	}
	mirror, err := encodePublicMirror(algorithm, key.Public())
	if err != nil {
		return fmt.Errorf("encode SafeNet import mirror: %w", err)
	}
	components, err := encodeImportComponents(algorithm, key)
	if err != nil {
		return err
	}

	tracker.SetStage("begin")
	err = mutationSession(session, tracker).WithTransaction(func(scoped *adapters.Session) error {
		if err := a.checkImportSlot(scoped, target); err != nil {
			return err
		}
		if err := writeImportKey(scoped.Client, target, algorithm, components, mirror, tracker); err != nil {
			return err
		}
		tracker.Confirm()
		return nil
	})
	if end, ok := err.(*piv.TransactionEndError); ok && end.CallbackSucceeded {
		tracker.SetStage("end")
		return safeNetMutation(target.slot, "import key", "transaction cleanup", true, err)
	}
	return err
}

func (a *Adapter) checkImportSlot(session *adapters.Session, target fusionImportTarget) error {
	if err := selectAdminApplet(session.Client); err != nil {
		return err
	}
	version, proof := operationbridge.WithCommandEvidence(session.Client, operation.Step{Stage: "read-version", Role: operation.Read, Object: 0xDF30})
	reply, err := version.ExecuteChecked(adminVersionCommand())
	if err != nil {
		return fmt.Errorf("read SafeNet admin applet version: %w", err)
	}
	if !proof.SuccessfulResponse() || !bytes.Equal(reply.Data, iso7816.EncodeTLV(0xDF30, []byte("v4.00"))) {
		return fmt.Errorf("%w: expected a verified SafeNet admin applet version v4.00", ErrImportTargetUnsupported)
	}
	if err := authenticateForMutation(session, a); err != nil {
		return fmt.Errorf("authenticate management key: %w", err)
	}

	metadata, err := readImportMetadata(session.Client, target, "inspect import metadata", operation.Read)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrImportSlotStateUnknown, err)
	}
	slot := target.slot
	if metadata.slot == byte(slot) && metadata.status == 0x05 {
		return fmt.Errorf("%w: slot %s has installed key metadata", ErrImportSlotNotEmpty, slot)
	}
	if metadata != (importSlotMetadata{slot: byte(slot), status: 0x03, algorithm: 0xFF, state: 0x00}) {
		return fmt.Errorf("%w: slot %s metadata does not describe an empty target", ErrImportSlotStateUnknown, slot)
	}
	if err := target.checkPublicObject(session.Client, target.standardTag, "inspect standard slot object"); err != nil {
		return err
	}
	return target.checkPublicObject(session.Client, target.mirrorTag, "inspect mirror slot object")
}

func (target fusionImportTarget) checkPublicObject(client *piv.Client, tag uint, stage string) error {
	slot := target.slot
	read, proof := operationbridge.WithCommandEvidence(client, operation.Step{Stage: stage, Role: operation.Read, Slot: byte(slot), Object: tag})
	data, err := read.GetData(tag)
	if err != nil {
		// Fusion uses 6A80 for missing slot objects. Require the original
		// GET DATA response and restrict this proof to the validated target.
		if direct, ok := proof.DirectResponse(); ok && direct.Header == [4]byte{0x00, 0xCB, 0x3F, 0xFF} &&
			(tag == target.standardTag || tag == target.mirrorTag) &&
			(isSafeNetClearAbsence(direct.Status) || direct.Status == iso7816.SwWrongData) {
			return nil
		}
		return fmt.Errorf("%w: read public object %06X in slot %s: %w", ErrImportSlotStateUnknown, tag, slot, err)
	}
	if !proof.SuccessfulResponse() {
		return fmt.Errorf("%w: public object %06X response is unverified", ErrImportSlotStateUnknown, tag)
	}
	if !bytes.Equal(data, []byte{0x53, 0x00}) {
		return fmt.Errorf("%w: public object %06X in slot %s is present", ErrImportSlotNotEmpty, tag, slot)
	}
	return nil
}

func writeImportKey(client *piv.Client, target fusionImportTarget, algorithm byte, components []importComponent, mirror []byte, tracker *operation.Tracker) error {
	slot := target.slot
	for _, component := range components {
		if err := writeImportObject(client, slot, target.generationTag, component.stage, component.value); err != nil {
			if tracker.Result().Outcome != operation.NotSent {
				return safeNetMutation(slot, "import key", component.stage, true, err)
			}
			return fmt.Errorf("import key in slot %s at %s: %w", slot, component.stage, err)
		}
	}
	mirrorTag := target.mirrorTag
	const storeStage = "store imported public key"
	if err := writeImportObject(client, slot, mirrorTag, storeStage, mirror); err != nil {
		return safeNetMutation(slot, "import key", storeStage, true, err)
	}
	const metadataStage = "verify import metadata"
	metadata, err := readImportMetadata(client, target, metadataStage, operation.Verify)
	if err != nil {
		return safeNetMutation(slot, "import key", metadataStage, true, err)
	}
	if metadata != (importSlotMetadata{slot: byte(slot), status: 0x05, algorithm: algorithm, state: 0xAA}) {
		return safeNetMutation(slot, "import key", metadataStage, true, errors.New("SafeNet metadata does not confirm the imported key"))
	}
	const mirrorStage = "verify imported public key"
	read, proof := operationbridge.WithCommandEvidence(client, operation.Step{
		Stage: mirrorStage, Role: operation.Verify, Slot: byte(slot), Object: mirrorTag, Required: true,
	})
	stored, err := read.GetData(mirrorTag)
	if err != nil {
		return safeNetMutation(slot, "import key", mirrorStage, true, err)
	}
	if !proof.SuccessfulResponse() || !bytes.Equal(stored, mirror) {
		return safeNetMutation(slot, "import key", mirrorStage, true, errors.New("SafeNet mirror readback does not confirm the imported public key"))
	}
	return nil
}

func writeImportObject(client *piv.Client, slot piv.Slot, tag uint, stage string, value []byte) error {
	write, proof := operationbridge.WithCommandEvidence(client, operation.Step{Stage: stage, Role: operation.Target, Slot: byte(slot), Object: tag})
	if err := write.PutData(tag, value); err != nil {
		return err
	}
	if !proof.SuccessfulResponse() {
		return errors.New("SafeNet import write response is unverified")
	}
	return nil
}

type importSlotMetadata struct {
	slot, status, algorithm, state byte
}

func readImportMetadata(client *piv.Client, target fusionImportTarget, stage string, role operation.Role) (importSlotMetadata, error) {
	read, proof := operationbridge.WithCommandEvidence(client, operation.Step{
		Stage: stage, Role: role, Slot: byte(target.slot), Object: target.generationTag, Required: role == operation.Verify,
	})
	data, err := getMetadata(read, target.generationTag)
	if err != nil {
		return importSlotMetadata{}, fmt.Errorf("read SafeNet import metadata: %w", err)
	}
	if !proof.SuccessfulResponse() {
		return importSlotMetadata{}, errors.New("SafeNet import metadata response is unverified")
	}
	return parseImportMetadata(data)
}

func parseImportMetadata(data []byte) (importSlotMetadata, error) {
	metadata := importSlotMetadata{}
	fields, err := generationMetadataFields(data)
	if err != nil {
		return metadata, fmt.Errorf("parse SafeNet import metadata: %w", err)
	}
	required := map[uint]*byte{0x83: &metadata.slot, 0x8A: &metadata.status, 0x80: &metadata.algorithm, 0x9D: &metadata.state}
	seen := make(map[uint]bool, len(required))
	for _, field := range fields {
		value, needed := required[field.Tag]
		if !needed {
			continue
		}
		if seen[field.Tag] || len(field.Value) != 1 {
			return importSlotMetadata{}, fmt.Errorf("SafeNet import metadata contains an invalid or duplicate field %02X", field.Tag)
		}
		seen[field.Tag] = true
		*value = field.Value[0]
	}
	if len(seen) != len(required) {
		return importSlotMetadata{}, errors.New("SafeNet import metadata is missing required fields")
	}
	return metadata, nil
}

var _ adapters.KeyImportAdapter = (*Adapter)(nil)
