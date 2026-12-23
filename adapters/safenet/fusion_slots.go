package safenet

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	fusionSlotStatusEmpty     = 0x03
	fusionSlotStatusInstalled = 0x05
	fusionSlotAlgorithmEmpty  = 0xFF
	fusionSlotStateEmpty      = 0x00
	fusionSlotStateGenerated  = 0x55
	fusionSlotStateImported   = 0xAA
)

var (
	// ErrFusionAdminVersionUnsupported reports an unsupported or unverified admin applet version.
	ErrFusionAdminVersionUnsupported = errors.New("expected a verified SafeNet admin applet version v4.00")
	// ErrFusionSlotMetadataInvalid reports metadata that cannot establish the container state.
	ErrFusionSlotMetadataInvalid = errors.New("invalid or unexpected SafeNet slot metadata")
	// ErrFusionSlotMetadataWrongReference reports metadata for a different slot.
	ErrFusionSlotMetadataWrongReference = errors.New("SafeNet metadata key reference does not match")
)

// SupportsRetiredSlots reports whether the session names a Fusion reader.
// It uses the reader name without performing card I/O.
func (a *Adapter) SupportsRetiredSlots(session *adapters.Session) bool {
	return session != nil && isFusionReader(session.ReaderName)
}

// FusionSlotStatus reads the vendor slot metadata without management
// authentication. An absent slot has verified empty metadata. A present slot
// has an occupied vendor key container, which may lack a usable private key.
func (a *Adapter) FusionSlotStatus(session *adapters.Session, slot piv.Slot) (adapters.SlotState, error) {
	if !a.SupportsRetiredSlots(session) {
		return adapters.SlotStateUnknown, errors.New("safenet: a Fusion reader is required to read vendor slot status")
	}
	target, err := fusionSlotForSlot(slot)
	if err != nil {
		return adapters.SlotStateUnknown, err
	}
	state := adapters.SlotStateUnknown
	err = session.WithTransaction(func(scoped *adapters.Session) error {
		if err := selectAdminApplet(scoped.Client); err != nil {
			return err
		}
		if err := checkFusionAdminVersion(scoped.Client); err != nil {
			return err
		}
		metadata, err := readFusionSlotMetadata(scoped.Client, target, "read Fusion slot status", operation.Read)
		if err != nil {
			return err
		}
		switch {
		case metadata == target.emptyMetadata():
			state = adapters.SlotStateAbsent
		case metadata.installed():
			state = adapters.SlotStatePresent
		default:
			return fmt.Errorf("%w: response does not establish the status of slot %s", ErrFusionSlotMetadataInvalid, slot)
		}
		return nil
	})
	if err != nil {
		return adapters.SlotStateUnknown, err
	}
	return state, nil
}

func checkFusionAdminVersion(client *piv.Client) error {
	version, proof := operationbridge.WithCommandEvidence(client, operation.Step{Stage: "read-version", Role: operation.Read, Object: 0xDF30})
	reply, err := version.ExecuteChecked(adminVersionCommand())
	if err != nil {
		return fmt.Errorf("read SafeNet admin applet version: %w", err)
	}
	if !proof.SuccessfulResponse() || !bytes.Equal(reply.Data, iso7816.EncodeTLV(0xDF30, []byte("v4.00"))) {
		return ErrFusionAdminVersionUnsupported
	}
	return nil
}

type fusionSlotMetadata struct {
	slot, status, algorithm, state byte
}

func (target fusionSlot) emptyMetadata() fusionSlotMetadata {
	return fusionSlotMetadata{slot: byte(target.slot), status: fusionSlotStatusEmpty, algorithm: fusionSlotAlgorithmEmpty, state: fusionSlotStateEmpty}
}

func (metadata fusionSlotMetadata) installed() bool {
	return metadata.status == fusionSlotStatusInstalled && metadata.algorithm != fusionSlotAlgorithmEmpty &&
		(metadata.state == fusionSlotStateEmpty || metadata.state == fusionSlotStateGenerated || metadata.state == fusionSlotStateImported)
}

func readFusionSlotMetadata(client *piv.Client, target fusionSlot, stage string, role operation.Role) (fusionSlotMetadata, error) {
	read, proof := operationbridge.WithCommandEvidence(client, operation.Step{
		Stage: stage, Role: role, Slot: byte(target.slot), Object: target.generationTag, Required: role == operation.Verify,
	})
	data, err := getMetadata(read, target.generationTag)
	if err != nil {
		return fusionSlotMetadata{}, fmt.Errorf("read SafeNet metadata for slot %s: %w", target.slot, err)
	}
	if !proof.SuccessfulResponse() {
		return fusionSlotMetadata{}, fmt.Errorf("%w: response is unverified", ErrFusionSlotMetadataInvalid)
	}
	metadata, err := parseFusionSlotMetadata(data)
	if err != nil {
		return fusionSlotMetadata{}, fmt.Errorf("%w: %w", ErrFusionSlotMetadataInvalid, err)
	}
	if metadata.slot != byte(target.slot) {
		return fusionSlotMetadata{}, fmt.Errorf("%w slot %s", ErrFusionSlotMetadataWrongReference, target.slot)
	}
	return metadata, nil
}

func parseFusionSlotMetadata(data []byte) (fusionSlotMetadata, error) {
	metadata := fusionSlotMetadata{}
	fields, err := generationMetadataFields(data)
	if err != nil {
		return metadata, fmt.Errorf("parse SafeNet slot metadata: %w", err)
	}
	required := map[uint]*byte{0x83: &metadata.slot, 0x8A: &metadata.status, 0x80: &metadata.algorithm, 0x9D: &metadata.state}
	seen := make(map[uint]bool, len(required))
	for _, field := range fields {
		value, needed := required[field.Tag]
		if !needed {
			continue
		}
		if seen[field.Tag] || len(field.Value) != 1 {
			return fusionSlotMetadata{}, fmt.Errorf("SafeNet slot metadata contains an invalid or duplicate field %02X", field.Tag)
		}
		seen[field.Tag] = true
		*value = field.Value[0]
	}
	if len(seen) != len(required) {
		return fusionSlotMetadata{}, errors.New("SafeNet slot metadata is missing required fields")
	}
	return metadata, nil
}
