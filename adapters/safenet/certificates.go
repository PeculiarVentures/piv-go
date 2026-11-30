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
		description := inspection.describe()
		if err := description.ValidateCertificateMutation(slot); err != nil {
			return err
		}

		operation, standardStage := "install certificate", "write standard certificate"
		key := certKey
		var standardObject []byte
		if certData == nil {
			operation, standardStage = "remove certificate", "clear standard certificate"
			if description.CertState == adapters.SlotStateAbsent {
				return nil
			}
			key = description.PublicKey
			if inspection.standard.CertState == adapters.SlotStatePresent || inspection.standard.PublicKey != nil {
				standardObject = iso7816.EncodeTLV(0x53, nil)
			}
		} else {
			if err := description.ValidateCertificateKey(certKey); err != nil {
				return err
			}
			matchingStandard := bytes.Equal(inspection.standard.CertDER, certData) &&
				inspection.standard.PublicKeySource != adapters.PublicKeySourceStoredTemplate
			if !matchingStandard {
				standardObject = buildCertificateObject(certData)
			} else if inspection.mirror.CertState == adapters.SlotStateAbsent && inspection.mirror.PublicKey == nil {
				// An unchanged standard certificate may be the only public
				// representation. Recover its key if it is later removed.
				return nil
			}
		}
		mirrorObject := iso7816.EncodeTLV(0x53, nil)
		if key != nil {
			algorithm, err := algorithmForPublicKey(key)
			if err != nil {
				return err
			}
			mirrorObject, err = encodePublicObject(algorithm, key)
			if err != nil {
				return err
			}
		}
		writeStandard := standardObject != nil && !bytes.Equal(inspection.standardData, standardObject)
		writeMirror := !bytes.Equal(inspection.mirrorData, mirrorObject)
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

		const mirrorStage = "preserve mirror public key"
		var wrote bool
		write := func(tag uint, object []byte, stage string) error {
			if err := scoped.Client.PutData(tag, object); err != nil {
				return safeNetWriteError(slot, operation, stage, wrote, err)
			}
			wrote = true
			return nil
		}
		// Preserve a sole mirror certificate until the replacement exists.
		standardFirst := certData != nil && inspection.standard.CertState == adapters.SlotStateAbsent && inspection.mirror.CertState == adapters.SlotStatePresent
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
