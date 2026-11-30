package yubikey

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
		return fmt.Errorf("parse certificate: certificate DER is required")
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
	return a.changeCertificate(session, slot, certData, false)
}

// ApplyCertificateChange rechecks the slot and applies the change only when
// current card state requires it.
func (a *Adapter) ApplyCertificateChange(session *adapters.Session, slot piv.Slot, certData []byte) (bool, error) {
	return a.changeCertificate(session, slot, certData, true)
}

// ErrCertificateAlgorithmUnsupported reports a slot algorithm that this
// adapter cannot use with an X.509 certificate.
var ErrCertificateAlgorithmUnsupported = errors.New("YubiKey slot does not support certificate import")

func (a *Adapter) changeCertificate(session *adapters.Session, slot piv.Slot, certData []byte, apply bool) (bool, error) {
	standaloneTag, err := PublicKeyObjectID(slot)
	if err != nil {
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
	err = session.WithTransaction(func(scoped *adapters.Session) error {
		metadata, metaErr := readSlotMetadata(scoped.Client, slot)
		inspection, err := a.inspectSlot(scoped, slot, metadata, metaErr)
		if err != nil {
			return err
		}
		write, err := inspection.planCertificateWrite(metadata, metaErr, certData, certKey)
		if err != nil || write == nil {
			return err
		}
		if !apply {
			changed = true
			return nil
		}
		if err := scoped.AuthenticateManagementKey(a); err != nil {
			return fmt.Errorf("authenticate management key: %w", err)
		}
		if err := write.apply(scoped.Client, slot, standaloneTag, inspection.standalone.PublicKey == nil, certData); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed, err
}

type certificateWrite struct {
	clearStandalone bool
	keepCertificate bool
	preserveData    []byte
	preserveKey     crypto.PublicKey
	algorithm       byte
	recovered       bool
}

func (i slotInspection) planCertificateWrite(metadata yubiKeySlotMetadata, metaErr error, certData []byte, certKey crypto.PublicKey) (*certificateWrite, error) {
	d, standard, standalone := i.description, i.standard, i.standalone
	removing := certData == nil
	badPayload := removing && standard.InvalidCertificatePayload
	if d.KeyState == adapters.SlotStateAbsent || removing && d.CertState == adapters.SlotStateAbsent {
		if err := d.ValidateCertificateMutation(d.Slot); err != nil || removing {
			return nil, err
		}
	}
	if d.KeyError != nil || standard.KeyError != nil || standalone.PublicKeyError != nil ||
		standard.CertError != nil && !badPayload {
		return nil, d.ValidateCertificateMutation(d.Slot)
	}

	// The certificate being replaced or removed does not establish the slot
	// key. Keep separate track of independently stored public material.
	key := metadata.PublicKey
	var templateKey crypto.PublicKey
	if standard.PublicKeySource == adapters.PublicKeySourceStoredTemplate && !standard.PublicKeyRecovered {
		templateKey = adapterslots.RefinePublicKeyAlgorithm(standard.PublicKey, metadata.Algorithm)
		if key != nil && !piv.PublicKeysEqual(key, templateKey) {
			return nil, piv.ErrPublicKeyConflict
		}
		if key == nil {
			key = templateKey
		}
	}
	write := &certificateWrite{}
	if standalone.PublicKey != nil {
		if key != nil && !piv.PublicKeysEqual(key, standalone.PublicKey) {
			if metadata.PublicKey == nil && !standalone.PublicKeyRecovered {
				return nil, piv.ErrPublicKeyConflict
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
	algorithm, _ := piv.PublicKeyAlgorithm(key)
	if key != nil && metaErr == nil && algorithm != metadata.Algorithm {
		return nil, piv.ErrPublicKeyConflict
	}
	if metadata.PublicKey == nil && (errors.Is(standard.PublicKeyError, piv.ErrPublicKeyConflict) ||
		key != nil && standard.PublicKeySource == adapters.PublicKeySourceCertificate && !piv.PublicKeysEqual(key, standard.PublicKey)) {
		return nil, piv.ErrPublicKeyConflict
	}
	if badPayload && key == nil {
		return nil, d.ValidateCertificateMutation(d.Slot)
	}

	if !removing {
		d.PublicKey = key
		if err := validateYubiKeyCertificateKey(d, metadata, metaErr, certKey); err != nil {
			return nil, err
		}
		algorithm, _ := piv.PublicKeyAlgorithm(certKey)
		key = adapterslots.RefinePublicKeyAlgorithm(key, algorithm)
		if standalone.PublicKeyRecovered && !piv.PublicKeysEqual(standalone.PublicKey, certKey) {
			write.clearStandalone = true
		}
		if bytes.Equal(standard.CertDER, certData) && standard.PublicKeySource != adapters.PublicKeySourceStoredTemplate {
			if !write.clearStandalone {
				return nil, nil
			}
			write.keepCertificate = true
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

func validateYubiKeyCertificateKey(d adapters.SlotDescription, metadata yubiKeySlotMetadata, metaErr error, certKey crypto.PublicKey) error {
	algorithm := metadata.Algorithm
	if metaErr != nil {
		algorithm, _ = piv.PublicKeyAlgorithm(d.PublicKey)
	}
	switch {
	case algorithm == piv.AlgX25519:
		return fmt.Errorf("x25519 certificate import is not supported: no X.509 profile: %w", ErrCertificateAlgorithmUnsupported)
	case piv.IsMLKEMAlgorithm(algorithm):
		return fmt.Errorf("certificate import for algorithm %s: %w", adapters.NormalizeKeyAlgorithm(algorithm), ErrCertificateAlgorithmUnsupported)
	}
	if err := d.ValidateCertificateKey(certKey); err != nil {
		return err
	}
	if metaErr == nil {
		certAlgorithm, _ := piv.PublicKeyAlgorithm(certKey)
		if certAlgorithm != metadata.Algorithm {
			return fmt.Errorf("yubikey: certificate algorithm does not match slot metadata 0x%02X: %w", metadata.Algorithm, piv.ErrPublicKeyConflict)
		}
	}
	return nil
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

func (w certificateWrite) apply(client *piv.Client, slot piv.Slot, standaloneTag uint, allowLegacy bool, certData []byte) error {
	operation := "remove certificate"
	if certData != nil {
		operation = "install certificate"
	}
	var wrote bool
	if w.preserveData != nil {
		if err := client.PutData(standaloneTag, w.preserveData); err != nil {
			if !allowLegacy || !legacyStorage(client, err) {
				return publicWriteError(slot, operation, "preserve public key", wrote, false, err)
			}
			if certData == nil {
				// On legacy applets a template replaces the shared certificate.
				if err := w.writeLegacyTemplate(client, slot); err != nil {
					return publicWriteError(slot, operation, "write legacy public template", wrote, false, err)
				}
				return nil
			}
		} else {
			wrote = true
		}
	}
	// Clear a superseded copy before changing the certificate so a failed
	// clear cannot leave a new certificate paired with the old public key.
	if w.clearStandalone {
		if err := client.PutData(standaloneTag, iso7816.EncodeTLV(0x53, nil)); err != nil {
			return publicWriteError(slot, operation, "clear stale standalone public key", wrote, false, err)
		}
		wrote = true
	}
	if w.keepCertificate {
		return nil
	}
	if certData != nil {
		if err := client.PutCertificate(slot, certData); err != nil {
			return publicWriteError(slot, operation, "write certificate", wrote, false, err)
		}
	} else if err := client.DeleteCertificate(slot); err != nil {
		return publicWriteError(slot, operation, "clear certificate", wrote, false, err)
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
