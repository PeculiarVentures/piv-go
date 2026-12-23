package safenet

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ReadCertificate reads a certificate from the SafeNet token.
// It prefers the standard PIV certificate object and falls back to the SafeNet
// mirror object when it has no certificate. On Fusion retired slots it checks
// both objects for ambiguous or unreadable public data.
func (a *Adapter) ReadCertificate(session *adapters.Session, slot piv.Slot) ([]byte, error) {
	return adapterslots.ReadWithTransaction(session, func(scoped *adapters.Session) ([]byte, error) {
		return a.readCertificate(scoped, slot)
	})
}

func (a *Adapter) readCertificate(session *adapters.Session, slot piv.Slot) ([]byte, error) {
	fusion := isFusionReader(session.ReaderName)
	if fusion && piv.IsRetiredSlot(slot) {
		inspection, err := a.inspectSlot(session, slot, false)
		if err != nil {
			return nil, err
		}
		description := inspection.describe()
		if description.PublicKeyError != nil {
			return nil, description.PublicKeyError
		}
		if description.CertState != adapters.SlotStatePresent {
			return nil, iso7816.StatusError(iso7816.SwFileNotFound)
		}
		return description.CertDER, nil
	}
	standardTag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return nil, err
	}
	standardData, standardErr := readPublicObject(session.Client, standardTag)
	var certData []byte
	if standardErr == nil {
		certData, standardErr = parsePublicObjectCertificate(publicObjectForParsing(fusion, standardTag, standardData))
	}
	if standardErr == nil {
		session.Observe(adapters.LogLevelDebug, a, "read-certificate", "read standard certificate object for slot %s", slot)
		return certData, nil
	}
	tag, err := mirrorObjectTag(slot)
	if err != nil {
		return nil, standardErr
	}
	session.Observe(adapters.LogLevelInfo, a, "read-certificate", "standard certificate object unavailable for slot %s, falling back to SafeNet mirror object", slot)
	data, mirrorErr := readPublicObject(session.Client, tag)
	if mirrorErr == nil {
		certData, mirrorErr = parsePublicObjectCertificate(publicObjectForParsing(fusion, tag, data))
	}
	if mirrorErr == nil && !confirmedCertificateAbsence(standardErr) {
		return nil, standardErr
	}
	if mirrorErr != nil {
		// Preserve the existing precedence for diagnostics from both copies.
		if confirmedCertificateAbsence(mirrorErr) && !confirmedCertificateAbsence(standardErr) {
			mirrorErr = standardErr
		}
		return nil, fmt.Errorf("read SafeNet certificate for slot %s: %w", slot, mirrorErr)
	}
	return certData, nil
}

// ReadPublicKey resolves one cached standard/mirror inspection pass.
func (a *Adapter) ReadPublicKey(session *adapters.Session, slot piv.Slot) (crypto.PublicKey, error) {
	d, err := a.DescribeSlot(session, slot)
	if err != nil {
		return nil, err
	}
	key, err := adapterslots.ResolvedPublicKey(d)
	if errors.Is(err, piv.ErrPublicKeyNotFound) {
		return nil, errors.Join(err, iso7816.StatusError(iso7816.SwFileNotFound))
	}
	return key, err
}

// DescribeSlot reports the observable slot state, including SafeNet mirror
// objects used when the standard PIV slot object is incomplete.
func (a *Adapter) DescribeSlot(session *adapters.Session, slot piv.Slot) (adapters.SlotDescription, error) {
	return adapterslots.ReadWithTransaction(session, func(scoped *adapters.Session) (adapters.SlotDescription, error) {
		inspection, err := a.inspectSlot(scoped, slot, false)
		return inspection.describe(), err
	})
}

type slotInspection struct {
	fusion                         bool
	standardTag, mirrorTag         uint
	standardData, mirrorData       []byte
	standardReadErr, mirrorReadErr error
	standard, mirror               adapters.SlotDescription
}

func (a *Adapter) inspectSlot(session *adapters.Session, slot piv.Slot, mutationProof bool) (slotInspection, error) {
	inspection := slotInspection{fusion: isFusionReader(session.ReaderName)}
	session.Observe(adapters.LogLevelDebug, a, "describe-slot", "inspecting SafeNet slot %s", slot)
	var target fusionSlot
	if inspection.fusion {
		var err error
		target, err = fusionSlotForSlot(slot)
		if err != nil {
			return inspection, err
		}
		inspection.standardTag, inspection.mirrorTag = target.standardTag, target.mirrorTag
	} else {
		var err error
		inspection.standardTag, err = piv.ObjectIDForSlot(slot)
		if err != nil {
			return inspection, err
		}
		inspection.mirrorTag, _ = mirrorObjectTag(slot)
	}
	strictRetiredRead := inspection.fusion && piv.IsRetiredSlot(slot)
	read := func(tag uint, stage string) ([]byte, adapters.SlotDescription, error) {
		if strictRetiredRead {
			return target.inspectPublicObject(session.Client, tag, stage)
		}
		var data []byte
		var err error
		if mutationProof {
			data, err = session.Client.GetData(tag)
		} else {
			data, err = readPublicObject(session.Client, tag)
		}
		parseData := data
		if err == nil {
			parseData = publicObjectForParsing(inspection.fusion, tag, data)
		}
		if mutationProof {
			return data, describePublicObjectForProof(tag, parseData, err), err
		}
		return data, adapterslots.DescribeDataObject(parseData, err), err
	}
	inspection.standardData, inspection.standard, inspection.standardReadErr = read(inspection.standardTag, "inspect standard slot object")
	inspection.standard.Slot = slot
	if strictRetiredRead && mutationProof && inspection.standard.PublicKeyError != nil {
		return inspection, nil
	}
	if inspection.mirrorTag == 0 {
		// Slots without a SafeNet mirror still have a standard PIV view.
		return inspection, nil
	}
	inspection.mirrorData, inspection.mirror, inspection.mirrorReadErr = read(inspection.mirrorTag, "inspect mirror slot object")
	inspection.mirror.Slot = slot
	if inspection.mirror.CertSource == adapters.CertificateSourceStandard {
		inspection.mirror.CertSource = adapters.CertificateSourceMirror
	}
	return inspection, nil
}

func (s slotInspection) describe() adapters.SlotDescription {
	if s.mirrorTag == 0 {
		return s.standard
	}
	description := mergeSlotObjects(s.standard, s.mirror)
	if s.fusion && piv.IsRetiredSlot(s.standard.Slot) && description.PublicKeyError != nil {
		description.SetKeyState(adapters.SlotStateError, description.PublicKeyError)
		description.PublicKey = nil
		description.StoredTemplateKey = nil
		description.PublicKeySource = ""
		description.KeyAlgorithm = "-"
		description.PublicKeyRecovered = false
	}
	return description
}

func mergeSlotObjects(standard, mirror adapters.SlotDescription) adapters.SlotDescription {
	d := adapterslots.MergePublicObjects(standard, mirror)
	if mirror.PublicKeyError != nil {
		d.PublicKeyError = errors.Join(mirror.PublicKeyError, d.PublicKeyError)
		d.SetKeyState(adapters.SlotStateError, d.PublicKeyError)
	}
	return d
}

// PutCertificate keeps standalone key material in the SafeNet mirror and
// writes only standard PIV fields to the standard certificate object. It
// verifies detected shared storage in the same transaction.
func (a *Adapter) PutCertificate(session *adapters.Session, slot piv.Slot, certData []byte) error {
	if certData == nil {
		return operationbridge.FinishOperation(operation.New(piv.OperationPutCertificate), fmt.Errorf("%w: certificate DER is required", adapters.ErrInvalidCertificate))
	}
	_, err := a.ApplyCertificateChange(session, slot, certData)
	return err
}

// DeleteCertificate recovers certificate-only public keys before deletion.
func (a *Adapter) DeleteCertificate(session *adapters.Session, slot piv.Slot) error {
	_, err := a.ApplyCertificateChange(session, slot, nil)
	return err
}

// CertificateChangeNeeded inspects both physical objects without authenticating
// or writing.
func (a *Adapter) CertificateChangeNeeded(session *adapters.Session, slot piv.Slot, certData []byte) (bool, error) {
	if a.SupportsRetiredSlots(session) && piv.IsRetiredSlot(slot) {
		session = mutationSession(session, operation.NewSensitive("preview-certificate-change"))
	}
	return a.changeCertificate(session, slot, certData, nil)
}

// ApplyCertificateChange rechecks both physical objects and writes only the
// copies that need updating.
func (a *Adapter) ApplyCertificateChange(session *adapters.Session, slot piv.Slot, certData []byte) (_ bool, err error) {
	id := piv.OperationPutCertificate
	if certData == nil {
		id = piv.OperationDeleteCertificate
	}
	newTracker := operation.New
	if a.SupportsRetiredSlots(session) && piv.IsRetiredSlot(slot) {
		newTracker = operation.NewSensitive
	}
	tracker := newTracker(id)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()
	return a.changeCertificate(mutationSession(session, tracker), slot, certData, tracker)
}

func (a *Adapter) changeCertificate(session *adapters.Session, slot piv.Slot, certData []byte, tracker *operation.Tracker) (bool, error) {
	retired := piv.IsRetiredSlot(slot)
	if retired {
		if !a.SupportsRetiredSlots(session) {
			return false, fmt.Errorf("SafeNet retired slot %s requires a Fusion reader: %w", slot, piv.ErrUnsupportedSlot)
		}
	} else if _, err := mirrorObjectTag(slot); err != nil {
		return false, err
	}
	var certKey crypto.PublicKey
	if certData != nil {
		key, err := adapters.ParseCertificateImportKey(certData)
		if err != nil {
			return false, fmt.Errorf("parse certificate: %w", err)
		}
		certKey = key
	}
	var changed bool
	if tracker != nil {
		tracker.SetStage("transaction")
	}
	err := session.WithTransaction(func(scoped *adapters.Session) (mutationErr error) {
		if tracker != nil {
			tracker.SetStage("inspect slot")
		}
		inspection, err := a.inspectSlot(scoped, slot, true)
		if err != nil {
			return err
		}
		if retired {
			changed, err = a.changeRetiredCertificate(scoped, inspection, certData, certKey, tracker)
			return err
		}
		shared, err := inspection.hasSharedCertificate(scoped.Client)
		if err != nil {
			return err
		}
		if certData != nil && !shared && hasIndependentTemplate(inspection.standard) && hasIndependentTemplate(inspection.mirror) &&
			piv.PublicKeysEqual(inspection.standard.PublicKey, inspection.mirror.PublicKey) {
			if err := inspection.validateCertificateInstallation(slot, certKey, false); err != nil {
				return err
			}
			if inspection.standard.CertState == adapters.SlotStatePresent && inspection.mirror.CertState == adapters.SlotStatePresent &&
				bytes.Equal(inspection.standard.CertDER, certData) && bytes.Equal(inspection.mirror.CertDER, certData) {
				return nil
			}
			return fmt.Errorf("slot %s: unconfirmed shared storage contains an independent key template: %w", slot, adapters.ErrCertificateKeyStorageUnavailable)
		}
		label, standardStage := "install certificate", adapters.StageWriteCertificate
		if certData == nil {
			label, standardStage = "remove certificate", "clear standard certificate"
		}
		var standardObject, mirrorObject []byte
		switch {
		case shared:
			standardObject, mirrorObject, err = inspection.sharedCertificateObjects(slot, certData, certKey)
		case certData == nil:
			standardObject, mirrorObject, err = inspection.certificateDeletionObjects(slot)
		default:
			standardObject, mirrorObject, err = inspection.certificateInstallationObjects(slot, certData, certKey)
		}
		if err != nil {
			return err
		}
		writeStandard := standardObject != nil && !bytes.Equal(inspection.standardData, standardObject)
		writeMirror := mirrorObject != nil && !bytes.Equal(inspection.mirrorData, mirrorObject)
		// Identical certificate copies may be aliases of one physical object.
		if certData != nil && !writeStandard && !hasIndependentTemplate(inspection.mirror) &&
			bytes.Equal(inspection.standard.CertDER, inspection.mirror.CertDER) {
			writeMirror = false
		}
		if !writeStandard && !writeMirror {
			return nil
		}
		if tracker == nil {
			changed = true
			return nil
		}
		if err := authenticateForMutation(scoped, a); err != nil {
			return fmt.Errorf("authenticate management key: %w", err)
		}

		mirrorStage := "preserve mirror public key"
		if bytes.Equal(mirrorObject, iso7816.EncodeTLV(0x53, nil)) {
			mirrorStage = "clear stale mirror public object"
		}
		var wrote, certificateWriteAttempted bool
		defer func() {
			var partial *adapters.SlotMutationError
			if certificateWriteAttempted && errors.As(mutationErr, &partial) {
				partial.CertificateWriteAttempted = true
			}
		}()
		write := func(tag uint, object []byte, stage string, role operation.Role, certificate bool) error {
			client := operationbridge.WithOperationStep(scoped.Client, operation.Step{
				Stage: stage, Role: role, Object: tag, Slot: byte(slot), Certificate: certificate,
				Required: role == operation.Prepare,
			})
			if err := client.PutData(tag, object); err != nil {
				return safeNetWriteError(slot, label, stage, wrote, err)
			}
			wrote = true
			return nil
		}
		writeStandardObject := func() error {
			certificateWriteAttempted = certData != nil
			return write(inspection.standardTag, standardObject, standardStage, operation.Target, certData != nil)
		}
		verify := func(tag uint, stage string) ([]byte, error) {
			client := operationbridge.WithOperationStep(scoped.Client, operation.Step{Stage: stage, Role: operation.Verify, Object: tag, Slot: byte(slot)})
			return client.GetData(tag)
		}
		// Install the certificate before clearing any certificate-derived copy.
		// Move standard templates to the mirror before replacing them.
		standardFirst := certData != nil && inspection.standard.PublicKeySource != adapters.PublicKeySourceStoredTemplate
		if writeStandard && standardFirst {
			if err := writeStandardObject(); err != nil {
				return err
			}
		}
		if writeMirror && standardFirst && writeStandard && bytes.Equal(mirrorObject, iso7816.EncodeTLV(0x53, nil)) {
			standardData, err := verify(inspection.standardTag, "verify standard certificate before mirror cleanup")
			currentStandard := describePublicObjectForProof(inspection.standardTag, standardData, err)
			if currentStandard.CertState != adapters.SlotStatePresent || currentStandard.PublicKeyError != nil ||
				!bytes.Equal(currentStandard.CertDER, certData) {
				return safeNetMutation(slot, label, "verify standard certificate before mirror cleanup", false,
					errors.Join(err, fmt.Errorf("standard certificate does not match the requested DER")))
			}
			observed, err := verify(inspection.mirrorTag, "inspect mirror after certificate write")
			if err != nil && !directlyAbsentPublicObject(inspection.mirrorTag, err) {
				return safeNetWriteError(slot, label, "inspect mirror after certificate write", wrote, err)
			}
			current := describePublicObjectForProof(inspection.mirrorTag, observed, err)
			switch {
			case current.CertState == adapters.SlotStateAbsent && current.PublicKey == nil && current.PublicKeyError == nil:
				writeMirror = false
			case current.CertState == adapters.SlotStatePresent && current.PublicKeyError == nil && bytes.Equal(current.CertDER, certData):
				writeMirror = false
			case !bytes.Equal(observed, inspection.mirrorData):
				tracker.SetStage("verify mirror after certificate write")
				return safeNetMutation(slot, label, "verify mirror after certificate write", false, fmt.Errorf("mirror object changed unexpectedly after standard write"))
			}
		}
		if writeMirror {
			role := operation.Target
			if certData != nil && writeStandard && !standardFirst {
				role = operation.Prepare
			}
			if err := write(inspection.mirrorTag, mirrorObject, mirrorStage, role, false); err != nil {
				return err
			}
		}
		if writeStandard && !standardFirst && certData == nil && writeMirror {
			preserved := adapterslots.DescribeDataObject(mirrorObject, nil)
			mirrorData, err := verify(inspection.mirrorTag, "verify preserved mirror public key")
			currentMirror := describePublicObjectForProof(inspection.mirrorTag, mirrorData, err)
			if currentMirror.CertState != adapters.SlotStateAbsent || currentMirror.PublicKeyError != nil ||
				currentMirror.PublicKeySource != preserved.PublicKeySource || currentMirror.PublicKeyRecovered != preserved.PublicKeyRecovered ||
				!piv.PublicKeysEqual(currentMirror.PublicKey, preserved.PublicKey) {
				return safeNetMutation(slot, label, "verify preserved mirror public key", false, errors.Join(err, fmt.Errorf("mirror public key was not preserved")))
			}
			observed, err := verify(inspection.standardTag, "inspect standard object after key preservation")
			if err != nil {
				return safeNetWriteError(slot, label, "inspect standard object after key preservation", wrote, err)
			}
			if !bytes.Equal(observed, inspection.standardData) {
				current := adapterslots.DescribeDataObject(observed, nil)
				if current.CertState != adapters.SlotStateAbsent || current.PublicKeyError != nil ||
					current.PublicKeySource != preserved.PublicKeySource || current.PublicKeyRecovered != preserved.PublicKeyRecovered ||
					!piv.PublicKeysEqual(current.PublicKey, preserved.PublicKey) {
					tracker.SetStage("verify preserved public key")
					return safeNetMutation(slot, label, "verify preserved public key", false, fmt.Errorf("standard object changed unexpectedly after mirror write"))
				}
				writeStandard = false
			}
		}
		if writeStandard && !standardFirst {
			if err := writeStandardObject(); err != nil {
				return err
			}
		}
		changed = true
		if shared {
			verify := *scoped
			verify.Client = operationbridge.WithOperationStep(scoped.Client, operation.Step{Stage: "verify shared certificate object", Role: operation.Verify, Slot: byte(slot)})
			if err := a.verifySharedCertificateChange(&verify, slot, standardObject, mirrorObject); err != nil {
				return safeNetMutation(slot, label, "verify shared certificate object", false, err)
			}
		}
		tracker.Confirm()
		return nil
	})
	return changed, err
}

func (s slotInspection) hasSharedCertificate(client *piv.Client) (bool, error) {
	// Matching public copies alone can also occur in two independent objects.
	sameCertificate := s.standard.CertState == adapters.SlotStatePresent && s.mirror.CertState == adapters.SlotStatePresent &&
		bytes.Equal(s.standard.CertDER, s.mirror.CertDER)
	sameTemplate := s.standard.CertState == adapters.SlotStateAbsent && s.mirror.CertState == adapters.SlotStateAbsent &&
		hasIndependentTemplate(s.standard) && hasIndependentTemplate(s.mirror) &&
		piv.PublicKeysEqual(s.standard.PublicKey, s.mirror.PublicKey)
	if !sameCertificate && !sameTemplate {
		return false, nil
	}
	return hasFusionNFCTokenLabel(client)
}

func hasFusionNFCTokenLabel(client *piv.Client) (bool, error) {
	label, err := readSafeNetTokenLabel(client)
	if err != nil {
		status, _ := piv.CommandResponseStatus(err)
		switch status {
		case iso7816.SwFileNotFound, iso7816.SwReferencedDataNotFound, iso7816.SwWrongData, iso7816.SwInsNotSupported, iso7816.SwClaNotSupported:
			return false, nil
		}
		return false, fmt.Errorf("safenet: identify shared certificate storage: %w", err)
	}
	return label == "eToken Fusion NFC PIV" || label == "Token Fusion NFC PIV", nil
}

func (s slotInspection) sharedCertificateObjects(slot piv.Slot, der []byte, key crypto.PublicKey) (standardObject, mirrorObject []byte, err error) {
	if der != nil {
		if err := s.validateCertificateInstallation(slot, key, true); err != nil {
			return nil, nil, err
		}
		if bytes.Equal(s.standard.CertDER, der) {
			return nil, nil, nil
		}
		return buildCertificateObject(der), nil, nil
	}

	if s.standard.CertState == adapters.SlotStateAbsent && s.mirror.CertState == adapters.SlotStateAbsent {
		return nil, nil, nil
	}
	_, mirrorObject, err = s.certificateDeletionObjects(slot)
	if err != nil {
		return nil, nil, err
	}
	if mirrorObject == nil {
		// The shared object may already contain a recovered template alongside the certificate.
		mirrorObject, err = s.recoveredCertificateKeyObject(s.mirror.PublicKey)
	}
	return nil, mirrorObject, err
}

func (a *Adapter) verifySharedCertificateChange(session *adapters.Session, slot piv.Slot, standardObject, mirrorObject []byte) error {
	observed, err := a.inspectSlot(session, slot, true)
	if err != nil {
		return err
	}
	if err := observed.describe().ValidateCertificateMutation(slot); err != nil {
		return joinReadbackErrors(err, observed)
	}
	if standardObject != nil {
		expected := adapterslots.DescribeDataObject(standardObject, nil)
		if bytes.Equal(observed.standard.CertDER, expected.CertDER) && bytes.Equal(observed.mirror.CertDER, expected.CertDER) {
			return nil
		}
	} else {
		expected := adapterslots.DescribeDataObject(mirrorObject, nil)
		if observed.standard.CertState == adapters.SlotStateAbsent && observed.mirror.CertState == adapters.SlotStateAbsent &&
			observed.mirror.PublicKeySource == expected.PublicKeySource && observed.mirror.PublicKeyRecovered == expected.PublicKeyRecovered &&
			piv.PublicKeysEqual(observed.mirror.PublicKey, expected.PublicKey) {
			return nil
		}
	}
	return joinReadbackErrors(fmt.Errorf("slot %s: readback does not match the expected shared object", slot), observed)
}

func joinReadbackErrors(err error, observed slotInspection) error {
	for _, cause := range []error{observed.standardReadErr, observed.mirrorReadErr} {
		if cause != nil && !errors.Is(err, cause) {
			err = errors.Join(err, cause)
		}
	}
	return err
}

func (s slotInspection) certificateInstallationObjects(slot piv.Slot, der []byte, key crypto.PublicKey) (standardObject, mirrorObject []byte, err error) {
	if err := s.validateCertificateInstallation(slot, key, false); err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(s.standard.CertDER, der) || s.standard.PublicKeySource == adapters.PublicKeySourceStoredTemplate {
		standardObject = buildCertificateObject(der)
	}
	switch {
	case hasIndependentTemplate(s.mirror):
		if s.mirror.CertState == adapters.SlotStatePresent {
			mirrorObject, err = s.mirrorTemplateFromObject(s.mirrorTag, s.mirrorData)
		}
	case hasIndependentTemplate(s.standard):
		mirrorObject, err = s.mirrorTemplateFromObject(s.standardTag, s.standardData)
	case s.standard.PublicKeyRecovered && !s.mirror.PublicKeyRecovered:
		// The recognized legacy recovery layout is also valid in the mirror.
		mirrorObject = s.standardData
	case s.mirror.CertState == adapters.SlotStatePresent,
		s.mirror.PublicKeyRecovered && !piv.PublicKeysEqual(s.mirror.PublicKey, key):
		mirrorObject = iso7816.EncodeTLV(0x53, nil)
	}
	return standardObject, mirrorObject, err
}

func (s slotInspection) validateCertificateInstallation(slot piv.Slot, key crypto.PublicKey, shared bool) error {
	if err := errors.Join(s.standard.ValidateCertificateMutation(slot), s.mirror.ValidateCertificateMutation(slot)); err != nil {
		return adapters.CertificateImportEvidenceError(err)
	}
	if _, err := s.certificatePublicKeyAlgorithm(key); err != nil {
		return fmt.Errorf("%w: %w", adapters.ErrCertificateKeyUnsupported, err)
	}
	if hasIndependentTemplate(s.standard) || hasIndependentTemplate(s.mirror) {
		// Recovered copies may be stale when stronger evidence is available.
		if s.standard.PublicKeyRecovered {
			s.standard.PublicKey = nil
		}
		if s.mirror.PublicKeyRecovered {
			s.mirror.PublicKey = nil
		}
	}
	description := s.describe()
	if shared && description.PublicKeySource == adapters.PublicKeySourceCertificate {
		if err := description.ValidateCertificateMutation(slot); err != nil {
			return adapters.CertificateImportEvidenceError(err)
		}
		if !piv.PublicKeysEqual(description.PublicKey, key) {
			return fmt.Errorf("slot %s: %w", slot, adapters.ErrCertificateKeyMismatch)
		}
		return nil
	}
	return description.ValidateCertificateKey(key)
}

func (s slotInspection) certificateDeletionObjects(slot piv.Slot) (standardObject, mirrorObject []byte, err error) {
	if hasIndependentTemplate(s.standard) || hasIndependentTemplate(s.mirror) {
		allowInvalidCertificateRemoval(&s.standard)
		allowInvalidCertificateRemoval(&s.mirror)
	}
	description := s.describe()
	if err := description.ValidateCertificateMutation(slot); err != nil {
		if errors.Is(err, piv.ErrPublicKeyConflict) && s.standard.PublicKeyError == nil && s.mirror.PublicKeyError == nil &&
			s.standard.PublicKeySource == adapters.PublicKeySourceCertificate && s.mirror.PublicKeyRecovered {
			return nil, nil, adapters.ErrCertificateRecoveredKeyConflict
		}
		return nil, nil, err
	}
	if description.CertState == adapters.SlotStateAbsent {
		return nil, nil, nil
	}
	if s.standard.CertState == adapters.SlotStatePresent {
		standardObject = iso7816.EncodeTLV(0x53, nil)
	}
	switch {
	case hasIndependentTemplate(s.mirror):
		if s.mirror.CertState == adapters.SlotStatePresent {
			mirrorObject, err = s.mirrorTemplateFromObject(s.mirrorTag, s.mirrorData)
		}
	case hasIndependentTemplate(s.standard) && standardObject != nil:
		mirrorObject, err = s.mirrorTemplateFromObject(s.standardTag, s.standardData)
	case s.standard.PublicKeySource == adapters.PublicKeySourceStoredTemplate:
		// A key-only standard object survives deletion of a mirror certificate.
		mirrorObject = iso7816.EncodeTLV(0x53, nil)
	case !s.mirror.PublicKeyRecovered:
		mirrorObject, err = s.recoveredCertificateKeyObject(description.PublicKey)
	}
	return standardObject, mirrorObject, err
}

func (s slotInspection) certificatePublicKeyAlgorithm(key crypto.PublicKey) (byte, error) {
	// Permit RSA-3072 for Fusion certificate changes independently of key generation.
	if rsaKey, ok := key.(*rsa.PublicKey); s.fusion && ok && rsaKey != nil && rsaKey.N != nil && rsaKey.N.BitLen() == 3072 {
		return piv.PublicKeyAlgorithm(key)
	}
	return algorithmForPublicKey(key)
}

func (s slotInspection) recoveredCertificateKeyObject(key crypto.PublicKey) ([]byte, error) {
	algorithm, err := s.certificatePublicKeyAlgorithm(key)
	if err != nil {
		return nil, err
	}
	return piv.EncodeRecoveredPublicKeyTemplateObject(algorithm, key)
}

func allowInvalidCertificateRemoval(d *adapters.SlotDescription) {
	if d.InvalidCertificatePayload && d.CertState == adapters.SlotStateError && d.KeyError == nil && d.KeyState != adapters.SlotStateError {
		// A recognized, readable object has a tag-70 field to clear. The
		// parser reported only its certificate decoding error for this copy.
		d.PublicKeyError = nil
		d.SetCertState(adapters.SlotStatePresent, nil)
	}
}

func hasIndependentTemplate(d adapters.SlotDescription) bool {
	return d.PublicKeySource == adapters.PublicKeySourceStoredTemplate && !d.PublicKeyRecovered && d.PublicKey != nil && d.KeyError == nil
}

// mirrorTemplateFromObject moves a previously validated template to the
// SafeNet mirror while dropping certificate fields and keeping its key bytes.
func (s slotInspection) mirrorTemplateFromObject(tag uint, data []byte) ([]byte, error) {
	if s.fusion && piv.IsRetiredSlot(s.standard.Slot) {
		data = normalizeFusionRSAObject(data)
	} else {
		data = publicObjectForParsing(s.fusion, tag, data)
	}
	outer, _, err := iso7816.ParseTLV(data)
	if err != nil {
		return nil, err
	}
	fields, err := iso7816.ParseAllTLV(outer.Value)
	if err != nil {
		return nil, err
	}
	template := iso7816.FindTag(fields, 0x7F49)
	if template == nil {
		return nil, piv.ErrPublicKeyNotFound
	}
	object := iso7816.EncodeTLV(template.Tag, template.Value)
	if algorithm := iso7816.FindTag(fields, 0x80); algorithm != nil {
		object = append(object, iso7816.EncodeTLV(algorithm.Tag, algorithm.Value)...)
	}
	object = append(object, iso7816.EncodeTLV(0x71, []byte{0})...)
	object = append(object, iso7816.EncodeTLV(0xFE, nil)...)
	return iso7816.EncodeTLV(0x53, object), nil
}

func safeNetMutation(slot piv.Slot, operation, stage string, keyChanged bool, err error) error {
	return &adapters.SlotMutationError{Slot: slot, Operation: operation, Stage: stage, PrivateKeyMayHaveChanged: keyChanged, Err: err}
}

func safeNetWriteError(slot piv.Slot, operation, stage string, priorMutation bool, err error) error {
	if priorMutation || internalutil.CardWriteMayHaveChanged(err) {
		return safeNetMutation(slot, operation, stage, false, err)
	}
	return fmt.Errorf("%s slot %s at %s: %w", operation, slot, stage, err)
}

var _ adapters.CertificateMutationAdapter = (*Adapter)(nil)

func buildCertificateObject(certData []byte) []byte {
	certObj := iso7816.EncodeTLV(0x70, certData)
	certObj = append(certObj, iso7816.EncodeTLV(0x71, []byte{0x00})...)
	certObj = append(certObj, iso7816.EncodeTLV(0xFE, nil)...)
	return iso7816.EncodeTLV(0x53, certObj)
}

// confirmedCertificateAbsence accepts status evidence from the original
// read or an explicit absence created by the local object decoder.
func confirmedCertificateAbsence(err error) bool {
	status, direct := piv.CommandResponseStatus(err)
	if explicit, ok := err.(interface{ StatusWord() uint16 }); !direct && ok {
		status = explicit.StatusWord()
	}
	return status == iso7816.SwFileNotFound || status == iso7816.SwReferencedDataNotFound
}
