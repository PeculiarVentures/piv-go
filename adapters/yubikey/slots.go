package yubikey

import (
	"errors"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// DescribeSlot uses YubiKey slot metadata to detect keys even when no standard
// public key object has been written to the slot object. The standard
// description is read once (key and certificate objects in one pass) and the
// vendor metadata is read once; successful values and errors are merged into
// the returned description without repeated reads.
// An outer transaction may reselect PIV and clear authentication. A nested
// transaction or an active PIV secure channel retains the current selection.
func (a *Adapter) DescribeSlot(session *adapters.Session, slot piv.Slot) (adapters.SlotDescription, error) {
	if err := validateReadableSlot(slot); err != nil {
		return adapters.SlotDescription{}, err
	}
	return adapterslots.ReadWithTransaction(session, func(scoped *adapters.Session) (adapters.SlotDescription, error) {
		metadata, metaErr := readSlotMetadata(scoped.Client, slot)
		inspection, err := a.inspectSlot(scoped, slot, metadata, metaErr)
		return inspection.description, err
	})
}

type slotInspection struct {
	description           adapters.SlotDescription
	standard              adapters.SlotDescription
	standardData          []byte
	standardReadError     error
	standalone            adapters.SlotDescription
	standaloneUnavailable error
	standaloneData        []byte
	standaloneReadError   error
	replacement           replacementMarker
}

func validateReadableSlot(slot piv.Slot) error {
	if slot == SlotAttestation {
		return nil
	}
	_, err := piv.ObjectIDForSlot(slot)
	return err
}

func (a *Adapter) inspectSlot(session *adapters.Session, slot piv.Slot, metadata yubiKeySlotMetadata, metaErr error) (slotInspection, error) {
	metadataObservation := classifySlotMetadata(metaErr)
	tag := uint(yubiKeyObjectAttestation)
	certSource := adapters.CertificateSourceAttestation
	if slot != SlotAttestation {
		var err error
		tag, err = piv.ObjectIDForSlot(slot)
		if err != nil {
			return slotInspection{}, err
		}
		certSource = adapters.CertificateSourceStandard
	}
	data, readErr := session.Client.GetData(tag)
	if slot == SlotAttestation && iso7816.IsStatus(readErr, iso7816.SwWrongData) {
		readErr = iso7816.StatusError(iso7816.SwFileNotFound)
	}
	description := adapterslots.DescribeDataObject(data, readErr)
	description.Slot = slot
	description.KeyMetadataObservation = metadataObservation
	if description.CertSource != "" || description.CertState == adapters.SlotStatePresent {
		description.CertSource = certSource
	}
	standard := description
	standardData := data
	standardReadError := readErr
	var standalone adapters.SlotDescription
	var standaloneUnavailable error
	var standaloneData []byte
	var standaloneReadError error
	var replacement replacementMarker
	if slot != SlotAttestation {
		tag, err := PublicKeyObjectID(slot)
		if err != nil {
			return slotInspection{}, err
		}
		data, readErr = session.Client.GetData(tag)
		standaloneData = data
		standaloneReadError = readErr
		if isStandaloneUnsupported(readErr) {
			standaloneUnavailable = readErr
		}
		if readErr == nil {
			replacement = parseReplacementMarker(slot, data)
			if replacement.kind != 0 {
				readErr = iso7816.StatusError(iso7816.SwFileNotFound)
			}
		}
		// Incorrect object-tag data is common on earlier firmware. An
		// unsupported instruction/class permits a native-only view when
		// metadata can independently supply the current key.
		if iso7816.IsStatus(readErr, iso7816.SwWrongData) ||
			isMetadataUnsupported(readErr) && (metadata.PublicKey != nil || metadataObservation == adapters.KeyMetadataAbsent) {
			readErr = iso7816.StatusError(iso7816.SwFileNotFound)
		}
		standalone = adapterslots.DescribeStandaloneDataObject(data, readErr)
		description.StandaloneKeyState = standalone.ManagedKeyState
		description.StandaloneKeyError = standalone.PublicKeyError
		description = adapterslots.MergePublicObjects(description, standalone)
	}
	confirmedReplacement := replacement.matches(metadata, metaErr) && replacementStandardEmpty(standard)
	switch {
	case confirmedReplacement:
		description.SetKeyState(adapters.SlotStatePresent, nil)
		description.ReplacementKeyPresent = true
		description.ManagedKeyState = adapters.SlotStateAbsent
	case metaErr == nil && metadata.PublicKey != nil:
		session.Observe(adapters.LogLevelDebug, a, "describe-slot", "using YubiKey metadata to mark public key presence for %s", slot)
		description.SetKeyState(adapters.SlotStatePresent, nil)
		description.ManagedKeyState = adapters.SlotStatePresent
		if description.PublicKey != nil && !piv.PublicKeysEqual(description.PublicKey, metadata.PublicKey) {
			description.PublicKeyError = errors.Join(description.PublicKeyError, piv.ErrPublicKeyConflict)
		}
		description.PublicKeyConsistent = description.PublicKeyError == nil
		description.PublicKey = metadata.PublicKey
		description.PublicKeySource = adapters.PublicKeySourceMetadata
		description.PublicKeyRecovered = false
		description.KeyAlgorithm = adapterslots.PublicKeyAlgorithmName(metadata.PublicKey)
	case metaErr == nil:
		// A successful slot metadata response establishes a key even when
		// this firmware omits the public-key field. Retain any public key
		// parsed from the slot object or its certificate.
		description.SetKeyState(adapters.SlotStatePresent, nil)
		if description.PublicKey == nil {
			description.KeyAlgorithm = string(adapters.NormalizeKeyAlgorithm(metadata.Algorithm))
		}
		if description.PublicKey != nil {
			description.PublicKey = adapterslots.RefinePublicKeyAlgorithm(description.PublicKey, metadata.Algorithm)
			description.KeyAlgorithm = adapterslots.PublicKeyAlgorithmName(description.PublicKey)
			algorithm, _ := piv.PublicKeyAlgorithm(description.PublicKey)
			if algorithm != metadata.Algorithm {
				description.PublicKeyError = errors.Join(description.PublicKeyError, piv.ErrPublicKeyConflict)
			}
		}
	case metadataObservation == adapters.KeyMetadataAbsent:
		// GET_METADATA reports the private-key slot itself as empty.
		description.SetKeyState(adapters.SlotStateAbsent, nil)
		if description.PublicKey != nil {
			description.PublicKeyError = errors.Join(description.PublicKeyError, piv.ErrPublicKeyConflict)
		}
		description.PublicKey = nil
		description.PublicKeySource = ""
		description.PublicKeyRecovered = false
		description.KeyAlgorithm = "-"
	case metadataObservation == adapters.KeyMetadataUnsupported:
		if description.KeyState == adapters.SlotStateUnknown {
			description.KeyUnknownReason = adapters.KeyUnknownReasonUnobservable
			session.Observe(adapters.LogLevelDebug, a, "describe-slot", "GET METADATA is unsupported; public storage cannot establish private-key presence for %s", slot)
		}
	default:
		// A failure leaves the private key unobservable, even when 7F49
		// supplies a valid public key. Keep that key and any certificate.
		description.SetKeyState(adapters.SlotStateError, errors.Join(description.KeyError, metaErr))
		description.PublicKeyError = errors.Join(description.PublicKeyError, metaErr)
	}

	if metaErr == nil && !confirmedReplacement {
		normalized := keyMetadataForSlot(slot, metadata)
		description.Metadata = &normalized
	}

	return slotInspection{
		description: description, standard: standard, standardData: standardData, standardReadError: standardReadError,
		standalone: standalone, standaloneUnavailable: standaloneUnavailable, standaloneData: standaloneData,
		standaloneReadError: standaloneReadError, replacement: replacement,
	}, nil
}

func classifySlotMetadata(err error) adapters.KeyMetadataObservation {
	if err == nil {
		return adapters.KeyMetadataPresent
	}
	status, _ := piv.CommandResponseStatus(err)
	switch status {
	case iso7816.SwFileNotFound, iso7816.SwReferencedDataNotFound:
		return adapters.KeyMetadataAbsent
	case iso7816.SwInsNotSupported, iso7816.SwClaNotSupported:
		return adapters.KeyMetadataUnsupported
	default:
		return adapters.KeyMetadataFailed
	}
}

// isNotFound reports a definitive empty-slot status from GET_METADATA:
// 6A82 (file not found) or 6A88 (referenced data not found, the empty-slot
// signal used by yubikit _list_keys). Unsupported metadata permits a
// public-object fallback; other failures are exposed as SlotStateError.
func isNotFound(err error) bool {
	return iso7816.IsStatus(err, iso7816.SwFileNotFound) ||
		iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound)
}
