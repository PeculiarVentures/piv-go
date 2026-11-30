package safenet

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ReadCertificate reads a certificate from the SafeNet token.
// It prefers the standard PIV certificate object and falls back to the SafeNet
// mirror object only when the standard object is unavailable.
func (a *Adapter) ReadCertificate(session *adapters.Session, slot piv.Slot) ([]byte, error) {
	return adapterslots.ReadWithTransaction(session, func(scoped *adapters.Session) ([]byte, error) {
		return a.readCertificate(scoped, slot)
	})
}

func (a *Adapter) readCertificate(session *adapters.Session, slot piv.Slot) ([]byte, error) {
	standardTag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return nil, err
	}
	standardData, standardErr := readPublicObject(session.Client, standardTag)
	var certData []byte
	if standardErr == nil {
		certData, standardErr = parsePublicObjectCertificate(standardData)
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
		certData, mirrorErr = parsePublicObjectCertificate(data)
	}
	if mirrorErr == nil && !isKeyNotFound(standardErr) {
		return nil, standardErr
	}
	if mirrorErr != nil {
		// Preserve the existing precedence for diagnostics from both copies.
		if isKeyNotFound(mirrorErr) && !isKeyNotFound(standardErr) {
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
		inspection, err := a.inspectSlot(scoped, slot)
		return inspection.describe(), err
	})
}

type slotInspection struct {
	standardTag, mirrorTag   uint
	standardData, mirrorData []byte
	standard, mirror         adapters.SlotDescription
}

func (a *Adapter) inspectSlot(session *adapters.Session, slot piv.Slot) (slotInspection, error) {
	var inspection slotInspection
	session.Observe(adapters.LogLevelDebug, a, "describe-slot", "inspecting SafeNet slot %s", slot)
	standardTag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return inspection, err
	}
	inspection.standardTag = standardTag
	standardData, standardErr := readPublicObject(session.Client, standardTag)
	inspection.standardData = standardData
	inspection.standard = adapterslots.DescribeDataObject(standardData, standardErr)
	inspection.standard.Slot = slot
	mirrorTag, err := mirrorObjectTag(slot)
	if err != nil {
		// Slots without a SafeNet mirror still have a standard PIV view.
		return inspection, nil
	}
	inspection.mirrorTag = mirrorTag
	mirrorData, mirrorErr := readPublicObject(session.Client, mirrorTag)
	inspection.mirrorData = mirrorData
	inspection.mirror = adapterslots.DescribeDataObject(mirrorData, mirrorErr)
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
	return mergeSlotObjects(s.standard, s.mirror)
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
// writes only standard PIV fields to the standard certificate object.
func (a *Adapter) PutCertificate(session *adapters.Session, slot piv.Slot, certData []byte) error {
	if certData == nil {
		return fmt.Errorf("parse certificate: certificate DER is required")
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
	return a.changeCertificate(session, slot, certData, false)
}

// ApplyCertificateChange rechecks both physical objects and writes only the
// copies that need updating.
func (a *Adapter) ApplyCertificateChange(session *adapters.Session, slot piv.Slot, certData []byte) (bool, error) {
	return a.changeCertificate(session, slot, certData, true)
}

func (a *Adapter) changeCertificate(session *adapters.Session, slot piv.Slot, certData []byte, apply bool) (bool, error) {
	if _, err := mirrorObjectTag(slot); err != nil {
		return false, err
	}
	var certKey crypto.PublicKey
	if certData != nil {
		key, err := piv.CertificatePublicKey(certData)
		if err != nil {
			return false, fmt.Errorf("parse certificate: %w", err)
		}
		certKey = key
	}
	var changed bool
	err := session.WithTransaction(func(scoped *adapters.Session) error {
		inspection, err := a.inspectSlot(scoped, slot)
		if err != nil {
			return err
		}
		operation, standardStage := "install certificate", "write standard certificate"
		var standardObject, mirrorObject []byte
		if certData == nil {
			operation, standardStage = "remove certificate", "clear standard certificate"
			standardObject, mirrorObject, err = inspection.certificateDeletionObjects(slot)
		} else {
			standardObject, mirrorObject, err = inspection.certificateInstallationObjects(slot, certData, certKey)
		}
		if err != nil {
			return err
		}
		writeStandard := standardObject != nil && !bytes.Equal(inspection.standardData, standardObject)
		writeMirror := mirrorObject != nil && !bytes.Equal(inspection.mirrorData, mirrorObject)
		if !writeStandard && !writeMirror {
			return nil
		}
		if !apply {
			changed = true
			return nil
		}
		if err := scoped.AuthenticateManagementKey(a); err != nil {
			return fmt.Errorf("authenticate management key: %w", err)
		}

		mirrorStage := "preserve mirror public key"
		if bytes.Equal(mirrorObject, iso7816.EncodeTLV(0x53, nil)) {
			mirrorStage = "clear stale mirror public object"
		}
		var wrote bool
		write := func(tag uint, object []byte, stage string) error {
			if err := scoped.Client.PutData(tag, object); err != nil {
				return safeNetWriteError(slot, operation, stage, wrote, err)
			}
			wrote = true
			return nil
		}
		// Install the certificate before clearing any certificate-derived copy.
		// Move independent standard templates to the mirror before replacing them.
		standardFirst := certData != nil && !hasIndependentTemplate(inspection.standard)
		if writeStandard && standardFirst {
			if err := write(inspection.standardTag, standardObject, standardStage); err != nil {
				return err
			}
		}
		if writeMirror {
			if err := write(inspection.mirrorTag, mirrorObject, mirrorStage); err != nil {
				return err
			}
		}
		if writeStandard && !standardFirst {
			if err := write(inspection.standardTag, standardObject, standardStage); err != nil {
				return err
			}
		}
		changed = true
		return nil
	})
	return changed, err
}

func (s slotInspection) certificateInstallationObjects(slot piv.Slot, der []byte, key crypto.PublicKey) (standardObject, mirrorObject []byte, err error) {
	if err := s.validateCertificateInstallation(slot, key); err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(s.standard.CertDER, der) || s.standard.PublicKeySource == adapters.PublicKeySourceStoredTemplate {
		standardObject = buildCertificateObject(der)
	}
	switch {
	case hasIndependentTemplate(s.mirror):
		if s.mirror.CertState == adapters.SlotStatePresent {
			mirrorObject, err = mirrorTemplateFromObject(s.mirrorData)
		}
	case hasIndependentTemplate(s.standard):
		mirrorObject, err = mirrorTemplateFromObject(s.standardData)
	case s.mirror.CertState == adapters.SlotStatePresent,
		s.mirror.PublicKeyRecovered && !piv.PublicKeysEqual(s.mirror.PublicKey, key):
		mirrorObject = iso7816.EncodeTLV(0x53, nil)
	}
	return standardObject, mirrorObject, err
}

func (s slotInspection) validateCertificateInstallation(slot piv.Slot, key crypto.PublicKey) error {
	if err := errors.Join(s.standard.ValidateCertificateMutation(slot), s.mirror.ValidateCertificateMutation(slot)); err != nil {
		return err
	}
	if _, err := algorithmForPublicKey(key); err != nil {
		return err
	}
	if !hasIndependentTemplate(s.standard) && !hasIndependentTemplate(s.mirror) {
		// Certificates and explicitly recovered templates are replaceable.
		return nil
	}
	// Compare independent templates with the incoming key and any readable
	// existing certificate. Recovered mirrors may be stale after a failed PUT.
	if s.standard.PublicKeyRecovered {
		s.standard.PublicKey = nil
	}
	if s.mirror.PublicKeyRecovered {
		s.mirror.PublicKey = nil
	}
	description := s.describe()
	if err := description.ValidateCertificateMutation(slot); err != nil {
		return err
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
			mirrorObject, err = mirrorTemplateFromObject(s.mirrorData)
		}
	case hasIndependentTemplate(s.standard) && standardObject != nil:
		mirrorObject, err = mirrorTemplateFromObject(s.standardData)
	case s.standard.PublicKeySource == adapters.PublicKeySourceStoredTemplate:
		// A key-only standard object survives deletion of a mirror certificate.
		mirrorObject = iso7816.EncodeTLV(0x53, nil)
	case !s.mirror.PublicKeyRecovered:
		algorithm, algorithmErr := algorithmForPublicKey(description.PublicKey)
		if algorithmErr != nil {
			return nil, nil, algorithmErr
		}
		mirrorObject, err = piv.EncodeRecoveredPublicKeyTemplateObject(algorithm, description.PublicKey)
	}
	return standardObject, mirrorObject, err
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
func mirrorTemplateFromObject(data []byte) ([]byte, error) {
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
	if priorMutation || writeMayHaveChangedCard(err) {
		return safeNetMutation(slot, operation, stage, false, err)
	}
	return fmt.Errorf("%s slot %s at %s: %w", operation, slot, stage, err)
}

func writeMayHaveChangedCard(err error) bool {
	status, known := iso7816.StatusWordFromError(err)
	// A lost response or a status indicating changed nonvolatile memory
	// cannot establish that the write had no effect.
	return !known || status>>8 == 0x63 || status>>8 == 0x65
}

var _ adapters.CertificateMutationAdapter = (*Adapter)(nil)

func buildCertificateObject(certData []byte) []byte {
	certObj := iso7816.EncodeTLV(0x70, certData)
	certObj = append(certObj, iso7816.EncodeTLV(0x71, []byte{0x00})...)
	certObj = append(certObj, iso7816.EncodeTLV(0xFE, nil)...)
	return iso7816.EncodeTLV(0x53, certObj)
}

// isKeyNotFound reports whether a public-key read failure definitively means
// the key is absent: only a 6A82/6A88 status (unwrapped through the SafeNet
// reader). Object structure errors leave the state unknown.
func isKeyNotFound(err error) bool {
	if err == nil {
		return false
	}
	return iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound)
}
