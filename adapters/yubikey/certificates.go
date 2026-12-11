package yubikey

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

// ReadCertificate reads a certificate from the slot using the standard PIV object.
//
// The YubiKey attestation slot (0xF9) is served from the vendor attestation
// object (0x5FFF01) holding the long-lived attestation certificate.
func (a *Adapter) ReadCertificate(session *adapters.Session, slot piv.Slot) ([]byte, error) {
	if err := requireSessionClient(session); err != nil {
		return nil, err
	}
	if slot == SlotAttestation {
		return a.AttestationCertificate(session)
	}
	tag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return nil, err
	}
	data, err := session.Client.GetData(tag)
	if err != nil {
		return nil, fmt.Errorf("yubikey: read certificate for slot %s: %w", slot, err)
	}
	return parseSlotCertificate(data)
}

func parseSlotCertificate(data []byte) ([]byte, error) {
	der, err := piv.ParseCertificateObjectDER(data)
	if err == nil {
		if len(der) == 0 {
			return nil, fmt.Errorf("yubikey: empty certificate payload: %w", piv.ErrMalformedPublicObject)
		}
		return der, nil
	}
	// Empty and valid legacy public-key objects have no certificate.
	// Preserve the parse error for malformed or unreadable storage.
	d := adapterslots.DescribeDataObject(data, nil)
	if d.CertState == adapters.SlotStateAbsent && d.PublicKeyError == nil {
		return nil, iso7816.StatusError(iso7816.SwFileNotFound)
	}
	return nil, errors.Join(piv.ErrMalformedPublicObject, err)
}

// PutCertificate validates the certificate and current public evidence before
// writing a standard PIV certificate object.
func (a *Adapter) PutCertificate(session *adapters.Session, slot piv.Slot, certData []byte) error {
	if certData == nil {
		return operationbridge.FinishOperation(operation.New(piv.OperationPutCertificate),
			fmt.Errorf("%w: certificate DER is required", adapters.ErrInvalidCertificate))
	}
	_, err := a.ApplyCertificateChange(session, slot, certData)
	return err
}

// DeleteCertificate recovers certificate-only public material before removal.
func (a *Adapter) DeleteCertificate(session *adapters.Session, slot piv.Slot) error {
	_, err := a.ApplyCertificateChange(session, slot, nil)
	return err
}

// CertificateChangeNeeded inspects the current slot without authenticating or
// writing.
func (a *Adapter) CertificateChangeNeeded(session *adapters.Session, slot piv.Slot, certData []byte) (bool, error) {
	return a.changeCertificate(session, slot, certData, nil)
}

// ApplyCertificateChange rechecks the slot and applies the change only when
// current card state requires it. The transaction checks the slot and certificate
// key before writing. Completion requires successful responses to every
// planned object write, including preserving or clearing stored public data
// when needed. A qualified successful PUT DATA response confirms its supplied
// object value for this operation. Successful installation does not add a
// second certificate read. A failed replacement may perform readback and
// recovery, recorded separately from the attempted installation.
func (a *Adapter) ApplyCertificateChange(session *adapters.Session, slot piv.Slot, certData []byte) (changed bool, err error) {
	id := piv.OperationPutCertificate
	if certData == nil {
		id = piv.OperationDeleteCertificate
	}
	tracker := operation.New(id)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()
	return a.changeCertificate(session, slot, certData, tracker)
}

// ErrCertificateAlgorithmUnsupported reports an unsupported certificate profile.
//
// Deprecated: use adapters.ErrCertificateKeyUnsupported.
var ErrCertificateAlgorithmUnsupported = errors.New("YubiKey slot does not support certificate import")

func (a *Adapter) changeCertificate(session *adapters.Session, slot piv.Slot, certData []byte, tracker *operation.Tracker) (bool, error) {
	standaloneTag, err := PublicKeyObjectID(slot)
	if err != nil {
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

	if tracker != nil {
		tracker.SetStage("begin")
		session = trackSession(session, tracker)
	}
	var changed bool
	err = session.WithTransaction(func(scoped *adapters.Session) error {
		if tracker != nil {
			tracker.SetStage("inspect slot")
		}
		metadata, metaErr := readSlotMetadata(scoped.Client, slot)
		inspection, err := a.inspectSlot(scoped, slot, metadata, metaErr)
		if err != nil {
			return err
		}
		write, err := inspection.planCertificateWrite(metadata, metaErr, certData, certKey, a.trustInstalledCertificateKey)
		if err != nil {
			return err
		}
		if write == nil {
			if tracker != nil {
				tracker.Confirm()
			}
			return nil
		}
		if inspection.replacement.kind != 0 && (write.clearStandalone || write.preserveData != nil) {
			return fmt.Errorf("slot %s: %w", slot, ErrKeyReplacementRequiresInspection)
		}
		if certData != nil && write.preserveData != nil && inspection.standaloneUnavailable != nil {
			return fmt.Errorf("%w: %w", adapters.ErrCertificateKeyStorageUnavailable, inspection.standaloneUnavailable)
		}
		if tracker == nil {
			changed = true
			return nil
		}
		tracker.SetStage("authenticate management key")
		if err := scoped.AuthenticateManagementKey(a); err != nil {
			return fmt.Errorf("authenticate management key: %w", err)
		}
		if err := write.apply(scoped.Client, slot, standaloneTag, inspection.standalone.PublicKey == nil, certData); err != nil {
			return err
		}
		changed = true
		tracker.Confirm()
		return nil
	})
	return changed, err
}

type certificateWrite struct {
	clearStandalone bool
	keepCertificate bool
	standardObject  []byte
	preserveData    []byte
	preserveKey     crypto.PublicKey
	algorithm       byte
	recovered       bool
	previousObject  []byte
	canRestore      bool
}

func (i slotInspection) planCertificateWrite(metadata yubiKeySlotMetadata, metaErr error, certData []byte, certKey crypto.PublicKey, trustInstalledCertificateKey bool) (*certificateWrite, error) {
	d, standard, standalone := i.description, i.standard, i.standalone
	removing := certData == nil
	badPayload := removing && standard.InvalidCertificatePayload
	evidenceError := func(err error) error {
		if removing {
			return err
		}
		return adapters.CertificateImportEvidenceError(err)
	}
	if !removing && (d.KeyState == adapters.SlotStateAbsent || d.ReplacementKeyPresent) {
		return nil, d.ValidateCertificateKey(certKey)
	}
	if removing && d.KeyState == adapters.SlotStateAbsent {
		// Native absence makes certificate-derived material obsolete, while
		// an independently stored template must survive certificate removal.
		if err := errors.Join(standard.PublicKeyError, standalone.PublicKeyError); err != nil {
			return nil, err
		}
		if standard.CertState == adapters.SlotStateAbsent {
			return nil, nil
		}
		write := &certificateWrite{clearStandalone: standalone.PublicKeyRecovered}
		if standard.PublicKeySource == adapters.PublicKeySourceStoredTemplate && !standard.PublicKeyRecovered {
			if standalone.PublicKey != nil && !standalone.PublicKeyRecovered && !piv.PublicKeysEqual(standard.StoredTemplateKey, standalone.PublicKey) {
				return nil, piv.ErrPublicKeyConflict
			}
			var err error
			write.standardObject, err = withoutCertificate(i.standardData)
			if err != nil {
				return nil, err
			}
		}
		return write, nil
	}
	if removing && d.CertState == adapters.SlotStateAbsent {
		return nil, d.ValidateCertificateMutation(d.Slot)
	}
	if d.KeyError != nil || standard.KeyError != nil || standalone.PublicKeyError != nil ||
		standard.CertError != nil && !badPayload {
		return nil, evidenceError(d.ValidateCertificateMutation(d.Slot))
	}

	// The certificate being replaced or removed does not establish the slot
	// key. Keep separate track of independently stored public material.
	key := metadata.PublicKey
	var templateKey crypto.PublicKey
	if standard.PublicKeySource == adapters.PublicKeySourceStoredTemplate && !standard.PublicKeyRecovered {
		templateKey = standard.PublicKey
		if !removing {
			templateKey = standard.StoredTemplateKey
		}
		templateKey = adapterslots.RefinePublicKeyAlgorithm(templateKey, metadata.Algorithm)
		if key != nil && !piv.PublicKeysEqual(key, templateKey) {
			return nil, evidenceError(piv.ErrPublicKeyConflict)
		}
		if key == nil {
			key = templateKey
		}
	}
	write := &certificateWrite{}
	if standalone.PublicKey != nil {
		if key != nil && !piv.PublicKeysEqual(key, standalone.PublicKey) {
			if !standalone.PublicKeyRecovered && (!removing || metadata.PublicKey == nil) {
				return nil, evidenceError(piv.ErrPublicKeyConflict)
			}
			write.clearStandalone = true
		}
		if key == nil && !standalone.PublicKeyRecovered {
			key = standalone.PublicKey
		} else if !standalone.PublicKeyRecovered && !write.clearStandalone {
			algorithm, _ := piv.PublicKeyAlgorithm(standalone.PublicKey)
			key = adapterslots.RefinePublicKeyAlgorithm(key, algorithm)
		}
	}
	key = adapterslots.RefinePublicKeyAlgorithm(key, metadata.Algorithm)
	if removing && key != nil && metaErr == nil {
		algorithm, _ := piv.PublicKeyAlgorithm(key)
		if algorithm != metadata.Algorithm {
			return nil, piv.ErrPublicKeyConflict
		}
	}
	if metadata.PublicKey == nil && (errors.Is(standard.PublicKeyError, piv.ErrPublicKeyConflict) ||
		key != nil && standard.PublicKeySource == adapters.PublicKeySourceCertificate && !piv.PublicKeysEqual(key, standard.PublicKey)) {
		return nil, evidenceError(piv.ErrPublicKeyConflict)
	}
	if badPayload && key == nil {
		return nil, d.ValidateCertificateMutation(d.Slot)
	}

	if !removing {
		independentKey := key
		if key == nil {
			// A retained marked recovery is a stored match on legacy cards.
			// Compare it with any still-present certificate before relying on it.
			if standard.PublicKeyRecovered {
				key = standard.StoredTemplateKey
			}
			if standalone.PublicKeyRecovered {
				if key != nil && !piv.PublicKeysEqual(key, standalone.PublicKey) {
					return nil, evidenceError(piv.ErrPublicKeyConflict)
				}
				key = standalone.PublicKey
			}
			if key != nil && standard.PublicKeySource == adapters.PublicKeySourceCertificate && !piv.PublicKeysEqual(key, standard.PublicKey) {
				return nil, evidenceError(piv.ErrPublicKeyConflict)
			}
			if key != nil && standard.PublicKeyRecovered && standalone.PublicKey == nil {
				write.preserveKey = key
				write.recovered = true
			}
		}
		if trustInstalledCertificateKey && key == nil && standard.PublicKeySource == adapters.PublicKeySourceCertificate &&
			(metaErr == nil || isMetadataUnsupported(metaErr)) {
			d.PublicKey = standard.PublicKey
			d.PublicKeySource = adapters.PublicKeySourceCertificate
		} else {
			// A matching native key may repair stale certificate evidence.
			d.PublicKey, d.StoredTemplateKey, d.PublicKeyError = key, key, nil
			d.PublicKeySource = adapters.PublicKeySourceStoredTemplate
			if metadata.PublicKey != nil {
				d.PublicKeySource = adapters.PublicKeySourceMetadata
			}
		}
		if err := validateYubiKeyCertificateKey(d, metadata, metaErr, certKey); err != nil {
			return nil, err
		}
		if standalone.PublicKeyRecovered && !piv.PublicKeysEqual(standalone.PublicKey, certKey) {
			write.clearStandalone = true
		}
		if bytes.Equal(standard.CertDER, certData) && standard.PublicKeySource != adapters.PublicKeySourceStoredTemplate {
			if !write.clearStandalone {
				return nil, nil
			}
			write.keepCertificate = true
		}
		if !write.keepCertificate && len(standard.CertDER) != 0 {
			write.previousObject = i.standardData
			if independentKey != nil {
				previousKey, err := piv.CertificatePublicKey(standard.CertDER)
				write.canRestore = err == nil && piv.PublicKeysEqual(independentKey, previousKey)
			}
		}
	}

	if metadata.PublicKey == nil && templateKey != nil && (standalone.PublicKey == nil || standalone.PublicKeyRecovered) {
		// A standard template will be overwritten. Preserve it with its
		// independent provenance, even if a recovered copy already agrees.
		write.preserveKey = key
		write.clearStandalone = false
	} else if removing && key == nil && standard.PublicKeySource == adapters.PublicKeySourceCertificate {
		algorithm, err := piv.PublicKeyAlgorithm(standard.PublicKey)
		if err != nil {
			return nil, err
		}
		if metaErr == nil && algorithm != metadata.Algorithm {
			return nil, piv.ErrPublicKeyConflict
		}
		if standalone.PublicKeyRecovered && !piv.PublicKeysEqual(standalone.PublicKey, standard.PublicKey) {
			return nil, adapters.ErrCertificateRecoveredKeyConflict
		}
		if standalone.PublicKey == nil {
			write.preserveKey = standard.PublicKey
			write.recovered = true
		}
	}
	if write.preserveKey != nil {
		if err := write.encodePreservedKey(); err != nil {
			return nil, err
		}
	}
	return write, nil
}

func withoutCertificate(data []byte) ([]byte, error) {
	outer, _, err := iso7816.ParseTLV(data)
	if err != nil {
		return nil, err
	}
	fields, err := iso7816.ParseAllTLV(outer.Value)
	if err != nil {
		return nil, err
	}
	var template []byte
	for _, field := range fields {
		if field.Tag != 0x70 && field.Tag != 0x71 && field.Tag != 0xFE {
			template = append(template, iso7816.EncodeTLV(field.Tag, field.Value)...)
		}
	}
	template = append(template, iso7816.EncodeTLV(0x71, []byte{0})...)
	template = append(template, iso7816.EncodeTLV(0xFE, nil)...)
	return iso7816.EncodeTLV(0x53, template), nil
}

func validateYubiKeyCertificateKey(d adapters.SlotDescription, metadata yubiKeySlotMetadata, metaErr error, certKey crypto.PublicKey) error {
	algorithm, algorithmErr := piv.PublicKeyAlgorithm(d.PublicKey)
	if metaErr == nil && d.PublicKey != nil && algorithmErr == nil && algorithm != metadata.Algorithm {
		return adapters.CertificateImportEvidenceError(piv.ErrPublicKeyConflict)
	}
	if d.PublicKeySource == adapters.PublicKeySourceCertificate {
		if err := d.ValidateCertificateMutation(d.Slot); err != nil {
			return adapters.CertificateImportEvidenceError(err)
		}
		if !piv.PublicKeysEqual(d.PublicKey, certKey) {
			return fmt.Errorf("slot %s: %w", d.Slot, adapters.ErrCertificateKeyMismatch)
		}
		return nil
	}
	return d.ValidateCertificateKey(certKey)
}

func (w *certificateWrite) encodePreservedKey() error {
	var err error
	w.algorithm, err = piv.PublicKeyAlgorithm(w.preserveKey)
	if err != nil {
		return err
	}
	encode := piv.EncodePublicKeyObject
	if w.recovered {
		encode = piv.EncodeRecoveredPublicKeyObject
	}
	w.preserveData, err = encode(w.algorithm, w.preserveKey)
	return err
}

func (w certificateWrite) apply(client *piv.Client, slot piv.Slot, standaloneTag uint, allowLegacy bool, certData []byte) (mutationErr error) {
	action := "remove certificate"
	if certData != nil {
		action = "install certificate"
	}
	var wrote, certificateWriteAttempted bool
	defer func() {
		var partial *adapters.SlotMutationError
		if certificateWriteAttempted && errors.As(mutationErr, &partial) {
			partial.CertificateWriteAttempted = true
		}
	}()
	if w.preserveData != nil {
		preserve := operationbridge.WithOperationStep(client, operation.Step{
			Role: operation.Prepare, Stage: "preserve public key",
			Slot: byte(slot), Object: standaloneTag, Required: true,
		})
		if err := preserve.PutData(standaloneTag, w.preserveData); err != nil {
			if certData != nil && (isNotFound(err) || isStandaloneUnsupported(err)) {
				return fmt.Errorf("%w: %w", adapters.ErrCertificateKeyStorageUnavailable, err)
			}
			if certData != nil || !allowLegacy || !legacyStorage(client, err) {
				return publicWriteError(slot, action, "preserve public key", wrote, false, err)
			}
			// On legacy applets a template replaces the shared certificate.
			if err := w.writeLegacyTemplate(certificateObjectStep(client, operation.Target, "write legacy public template", slot), slot); err != nil {
				return publicWriteError(slot, action, "write legacy public template", wrote, false, err)
			}
			operationbridge.ConfirmOperationFallback(preserve, func(e operation.CommandEvidence) bool {
				return e.Header == [4]byte{0, 0xDB, 0x3F, 0xFF} && e.Step.Object == standaloneTag &&
					(e.Status == iso7816.SwFileNotFound || e.Status == iso7816.SwWrongData)
			})
			return nil
		} else {
			wrote = true
		}
	}
	// Clear a superseded copy before changing the certificate so a failed
	// clear cannot leave a new certificate paired with the old public key.
	if w.clearStandalone {
		role := operation.Prepare
		if w.keepCertificate {
			role = operation.Target
		}
		clear := operationbridge.WithOperationStep(client, operation.Step{
			Role: role, Stage: "clear stale standalone public key",
			Slot: byte(slot), Object: standaloneTag, Required: true,
		})
		if err := clear.PutData(standaloneTag, iso7816.EncodeTLV(0x53, nil)); err != nil {
			return publicWriteError(slot, action, "clear stale standalone public key", wrote, false, err)
		}
		wrote = true
	}
	if w.keepCertificate {
		return nil
	}
	if certData != nil {
		certificateWriteAttempted = true
		tag, _ := piv.ObjectIDForSlot(slot)
		writeClient := operationbridge.WithOperationStep(client, operation.Step{
			Role: operation.Target, Stage: adapters.StageWriteCertificate,
			Slot: byte(slot), Object: tag, Certificate: true,
		})
		if err := writeClient.PutCertificate(slot, certData); err != nil {
			if status, _ := piv.CommandResponseStatus(err); status == iso7816.SwMemoryFailure && w.previousObject != nil {
				err = w.recoverCertificate(client, slot, err)
			}
			return publicWriteError(slot, action, adapters.StageWriteCertificate, wrote, false, err)
		}
	} else if w.standardObject != nil {
		tag, err := piv.ObjectIDForSlot(slot)
		if err != nil {
			return err
		}
		if err := slotStep(client, operation.Target, "preserve standard public key", slot, tag).
			PutData(tag, w.standardObject); err != nil {
			return publicWriteError(slot, action, "preserve standard public key", wrote, false, err)
		}
	} else if err := certificateObjectStep(client, operation.Target, "clear certificate", slot).DeleteCertificate(slot); err != nil {
		return publicWriteError(slot, action, "clear certificate", wrote, false, err)
	}
	return nil
}

func (w certificateWrite) writeLegacyTemplate(client *piv.Client, slot piv.Slot) error {
	if !w.recovered {
		return storePublicKey(client, 0, slot, w.algorithm, w.preserveKey)
	}
	data, err := piv.EncodeRecoveredPublicKeyTemplateObject(w.algorithm, w.preserveKey)
	if err != nil {
		return err
	}
	tag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return err
	}
	return client.PutData(tag, data)
}

var _ adapters.CertificateMutationAdapter = (*Adapter)(nil)
