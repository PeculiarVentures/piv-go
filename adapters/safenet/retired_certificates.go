package safenet

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type retiredCertificatePlan struct {
	writeStandard bool
	prepareMirror []byte
	cleanMirror   []byte
}

func (s slotInspection) planRetiredCertificate(client *piv.Client, der []byte, key crypto.PublicKey) (retiredCertificatePlan, error) {
	var plan retiredCertificatePlan
	description := s.describe()
	slot := description.Slot
	if err := description.ValidateCertificateMutation(slot); err != nil {
		if der != nil {
			err = adapters.CertificateImportEvidenceError(err)
		}
		return plan, err
	}
	if der == nil {
		plan.writeStandard = s.standard.CertState == adapters.SlotStatePresent
		mirrorCert := s.mirror.CertState == adapters.SlotStatePresent
		switch {
		case mirrorCert && hasStoredCertificateKey(s.mirror):
			object, err := s.retiredStoredKeyObject(s.mirror, s.mirrorTag, s.mirrorData)
			plan.prepareMirror = object
			return plan, err
		case plan.writeStandard && !hasStoredCertificateKey(s.mirror):
			object, err := s.retiredStoredKeyObject(s.standard, s.standardTag, s.standardData)
			plan.prepareMirror = object
			return plan, err
		case mirrorCert && hasStoredCertificateKey(s.standard):
			plan.cleanMirror = iso7816.EncodeTLV(0x53, nil)
		case mirrorCert:
			object, err := s.recoveredCertificateKeyObject(description.PublicKey)
			plan.prepareMirror = object
			return plan, err
		}
		return plan, nil
	}

	var installedCertificateEvidence bool
	if description.PublicKeySource == adapters.PublicKeySourceCertificate {
		// Use the existing Fusion certificate-only comparison rule. The
		// identity and matching DER do not establish the write topology.
		var err error
		installedCertificateEvidence, err = s.hasSharedCertificate(client)
		if err != nil {
			return plan, adapters.CertificateImportEvidenceError(err)
		}
	}
	if err := s.validateCertificateInstallation(slot, key, installedCertificateEvidence); err != nil {
		return plan, err
	}
	plan.writeStandard = !bytes.Equal(s.standard.CertDER, der)
	cleanMirror := s.mirror.CertState == adapters.SlotStatePresent && !bytes.Equal(s.mirror.CertDER, der)
	if (plan.writeStandard || cleanMirror) && hasStoredCertificateKey(s.standard) && hasStoredCertificateKey(s.mirror) {
		// Matching templates may be two views of a single object. If a
		// write leaves only matching certificates, future changes must be
		// able to use the label-gated certificate comparison.
		known, err := hasFusionNFCTokenLabel(client)
		if err != nil {
			return plan, adapters.CertificateImportEvidenceError(err)
		}
		if !known {
			return plan, fmt.Errorf("slot %s: unconfirmed shared storage contains matching key templates: %w", slot, adapters.ErrCertificateKeyStorageUnavailable)
		}
	}
	if plan.writeStandard && hasStoredCertificateKey(s.standard) && !hasStoredCertificateKey(s.mirror) {
		object, err := s.retiredStoredKeyObject(s.standard, s.standardTag, s.standardData)
		plan.prepareMirror = object
		return plan, err
	}
	if cleanMirror {
		var err error
		plan.cleanMirror = iso7816.EncodeTLV(0x53, nil)
		if hasStoredCertificateKey(s.mirror) {
			plan.cleanMirror, err = s.retiredStoredKeyObject(s.mirror, s.mirrorTag, s.mirrorData)
		} else if installedCertificateEvidence {
			// If the copies turn out to be independent, retain evidence for
			// later changes when replacing the older mirror certificate.
			plan.cleanMirror, err = s.recoveredCertificateKeyObject(key)
		}
		return plan, err
	}
	return plan, nil
}

func hasStoredCertificateKey(d adapters.SlotDescription) bool {
	return d.PublicKeySource == adapters.PublicKeySourceStoredTemplate && d.PublicKey != nil
}

func (s slotInspection) retiredStoredKeyObject(d adapters.SlotDescription, tag uint, data []byte) ([]byte, error) {
	if hasIndependentTemplate(d) {
		return s.mirrorTemplateFromObject(tag, data)
	}
	return s.recoveredCertificateKeyObject(d.PublicKey)
}

// changeRetiredCertificate runs under the same PIV transaction as inspection.
// It checks both views after every write before issuing a dependent change.
func (a *Adapter) changeRetiredCertificate(session *adapters.Session, before slotInspection, der []byte, key crypto.PublicKey, tracker *operation.Tracker) (_ bool, err error) {
	slot := before.standard.Slot
	plan, err := before.planRetiredCertificate(session.Client, der, key)
	if err != nil {
		return false, err
	}
	if !plan.writeStandard && plan.prepareMirror == nil && plan.cleanMirror == nil {
		return false, nil
	}
	if tracker == nil {
		return true, nil
	}
	if err := authenticateForMutation(session, a); err != nil {
		return false, fmt.Errorf("authenticate management key: %w", err)
	}

	label := "install certificate"
	if der == nil {
		label = "remove certificate"
		key = before.describe().PublicKey
	}
	defer func() {
		var partial *adapters.SlotMutationError
		if errors.As(err, &partial) {
			partial.CertificateWriteAttempted = len(tracker.Result().CertificateWrites) != 0
		}
	}()
	var wrote bool
	write := func(tag uint, value []byte, stage string, role operation.Role, certificate bool) error {
		client, proof := operationbridge.WithCommandEvidence(session.Client, operation.Step{
			Stage: stage, Role: role, Object: tag, Slot: byte(slot), Certificate: certificate, Required: role == operation.Prepare,
		})
		err := client.PutData(tag, value)
		if err == nil && !proof.SuccessfulResponse() {
			return safeNetMutation(slot, label, stage, false, errors.New("SafeNet public object write response is unverified"))
		}
		if err != nil {
			_, direct := proof.DirectResponse()
			if direct && bytes.Equal(value, []byte{0x53, 0x00}) {
				err = verifyRejectedSafeNetClear(client, proof, value, true, err)
				stage = tracker.Result().Stage
			}
			if err != nil {
				if !direct && tracker.Result().Outcome != operation.NotSent {
					return safeNetMutation(slot, label, stage, false, err)
				}
				return safeNetWriteError(slot, label, stage, wrote, err)
			}
		}
		wrote = true
		return nil
	}
	check := func(stage string, accept func(slotInspection) bool) (slotInspection, error) {
		observed, err := a.inspectSlot(session, slot, true)
		tracker.SetStage(stage)
		if err == nil {
			description := observed.describe()
			err = description.ValidateCertificateMutation(slot)
			if err == nil && (!piv.PublicKeysEqual(description.PublicKey, key) || !accept(observed)) {
				err = errors.New("SafeNet public object readback does not match the expected certificate and key state")
			}
		}
		if err != nil {
			return observed, safeNetMutation(slot, label, stage, false, err)
		}
		return observed, nil
	}
	observed := before
	if plan.prepareMirror != nil {
		role := operation.Prepare
		if der == nil {
			// This is also the removal write when the public views alias.
			role = operation.Target
		}
		if err := write(before.mirrorTag, plan.prepareMirror, "preserve mirror public key", role, false); err != nil {
			return false, err
		}
		observed, err = check("verify preserved mirror public key", func(current slotInspection) bool {
			return matchesRetiredCertificateFreeObject(current.mirror, plan.prepareMirror) &&
				(bytes.Equal(current.standardData, before.standardData) || matchesRetiredCertificateFreeObject(current.standard, plan.prepareMirror))
		})
		if err != nil {
			return false, err
		}
	}
	if der != nil && plan.writeStandard {
		if err := write(before.standardTag, buildCertificateObject(der), adapters.StageWriteCertificate, operation.Target, true); err != nil {
			return false, err
		}
		priorMirror := observed.mirrorData
		observed, err = check("verify installed certificate", func(current slotInspection) bool {
			return bytes.Equal(current.standard.CertDER, der) &&
				(bytes.Equal(current.mirrorData, priorMirror) || bytes.Equal(current.mirror.CertDER, der))
		})
		if err != nil {
			return false, err
		}
	}
	if plan.cleanMirror != nil && observed.mirror.CertState == adapters.SlotStatePresent && !bytes.Equal(observed.mirror.CertDER, der) {
		if err := write(before.mirrorTag, plan.cleanMirror, "clear mirror certificate", operation.Target, false); err != nil {
			return false, err
		}
		priorStandard := observed.standardData
		observed, err = check("verify cleared mirror certificate", func(current slotInspection) bool {
			return bytes.Equal(current.standardData, priorStandard) && matchesRetiredCertificateFreeObject(current.mirror, plan.cleanMirror)
		})
		if err != nil {
			return false, err
		}
	}
	if der == nil && plan.writeStandard && observed.standard.CertState == adapters.SlotStatePresent {
		if err := write(before.standardTag, iso7816.EncodeTLV(0x53, nil), "clear standard certificate", operation.Target, false); err != nil {
			return false, err
		}
		priorMirror := observed.mirrorData
		_, err = check("verify cleared standard certificate", func(current slotInspection) bool {
			return current.standard.CertState == adapters.SlotStateAbsent &&
				current.mirror.CertState == adapters.SlotStateAbsent && bytes.Equal(current.mirrorData, priorMirror)
		})
		if err != nil {
			return false, err
		}
	}
	tracker.Confirm()
	return true, nil
}

func matchesRetiredCertificateFreeObject(observed adapters.SlotDescription, value []byte) bool {
	expected := adapterslots.DescribeDataObject(value, nil)
	return observed.CertState == adapters.SlotStateAbsent &&
		observed.PublicKeySource == expected.PublicKeySource &&
		observed.PublicKeyRecovered == expected.PublicKeyRecovered &&
		(observed.PublicKey == nil && expected.PublicKey == nil || piv.PublicKeysEqual(observed.PublicKey, expected.PublicKey))
}
