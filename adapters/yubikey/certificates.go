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
	if _, err := piv.ObjectIDForSlot(slot); err != nil {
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
		metadata, metaErr := readSlotMetadata(scoped.Client, slot)
		inspection, err := a.inspectSlot(scoped, slot, metadata, metaErr)
		if err != nil {
			return err
		}
		d := inspection.description
		if err := d.ValidateCertificateMutation(slot); err != nil {
			return err
		}

		key := d.PublicKey
		operation := "remove certificate"
		if certData == nil {
			if d.CertState == adapters.SlotStateAbsent {
				return nil
			}
		} else {
			operation = "install certificate"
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
			if bytes.Equal(d.CertDER, certData) && inspection.standard.PublicKeySource != adapters.PublicKeySourceStoredTemplate {
				return nil
			}
			key = certKey
		}
		preserve := key != nil && d.PublicKeySource != adapters.PublicKeySourceMetadata && d.StandaloneKeyState != adapters.SlotStatePresent
		var algorithm byte
		if preserve {
			algorithm, err = piv.PublicKeyAlgorithm(key)
			if err != nil {
				return err
			}
			// Both the standalone and legacy encoders use this key format.
			if _, err := piv.EncodePublicKeyObject(algorithm, key); err != nil {
				return err
			}
		}
		if !apply {
			changed = true
			return nil
		}
		if err := scoped.AuthenticateManagementKey(a); err != nil {
			return fmt.Errorf("authenticate management key: %w", err)
		}
		if preserve {
			legacy, err := preservePublicKey(scoped, slot, algorithm, key)
			if err != nil {
				return mutationError(slot, operation, "preserve public key", false, err)
			}
			if legacy && certData == nil {
				// On legacy applets a template replaces the shared certificate.
				if err := storePublicKey(scoped.Client, 0, slot, algorithm, key); err != nil {
					return mutationError(slot, operation, "write legacy public template", false, err)
				}
				changed = true
				return nil
			}
		}
		if certData != nil {
			if err := scoped.Client.PutCertificate(slot, certData); err != nil {
				return mutationError(slot, operation, "write certificate", false, err)
			}
		} else if err := scoped.Client.DeleteCertificate(slot); err != nil {
			return mutationError(slot, operation, "clear certificate", false, err)
		}
		changed = true
		return nil
	})
	return changed, err
}

var _ adapters.CertificateMutationAdapter = (*Adapter)(nil)
