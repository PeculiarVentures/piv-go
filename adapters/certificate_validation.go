package adapters

import (
	"crypto"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrCertificateRecoveredKeyConflict reports a certificate deletion refused
// because a replaceable key recovered from a prior certificate differs from
// the slot's current certificate.
var ErrCertificateRecoveredKeyConflict = fmt.Errorf("current certificate conflicts with a recovered public key: %w", piv.ErrPublicKeyConflict)

// ValidateCertificateMutation reports whether the described slot state is
// consistent enough to consider a certificate change. Adapters independently
// inspect the current card before writing.
func (d SlotDescription) ValidateCertificateMutation(slot piv.Slot) error {
	if d.Slot != slot {
		return fmt.Errorf("adapters: inspection belongs to slot %s, requested %s", d.Slot, slot)
	}
	if err := errors.Join(d.PublicKeyError, d.KeyError, d.CertError); err != nil {
		return err
	}
	if d.KeyState == SlotStateError {
		return fmt.Errorf("adapters: private key state could not be inspected for slot %s", slot)
	}
	if d.CertState != SlotStatePresent && d.CertState != SlotStateAbsent {
		return fmt.Errorf("adapters: certificate state is unconfirmed for slot %s", slot)
	}
	return nil
}

// ValidateCertificateKey matches the incoming subject key against previously
// resolved slot evidence. A persisted template establishes a stored match only;
// native metadata or a cryptographic operation is needed to assess key presence.
func (d SlotDescription) ValidateCertificateKey(key crypto.PublicKey) error {
	evidenceErr := CertificateImportEvidenceError(d.ValidateCertificateMutation(d.Slot))
	if d.KeyState == SlotStateAbsent {
		return errors.Join(fmt.Errorf("slot %s: %w", d.Slot, ErrCertificateKeyUnavailable), evidenceErr)
	}
	if evidenceErr != nil {
		return evidenceErr
	}
	if d.PublicKeySource == PublicKeySourceStoredTemplate && d.StoredTemplateKey != nil {
		d.PublicKey = d.StoredTemplateKey
		// An unmarked legacy raw key needs independently observed type
		// information. The certificate cannot identify that type by itself.
		if legacy, ok := d.PublicKey.(*piv.OpaquePublicKey); ok && legacy != nil && legacy.Algorithm == 0 && d.KeyState == SlotStatePresent && d.Metadata != nil {
			switch d.Metadata.Algorithm {
			case KeyAlgorithmEd25519:
				d.PublicKey = &piv.OpaquePublicKey{Algorithm: piv.AlgEd25519, Raw: legacy.Raw}
			case KeyAlgorithmX25519:
				d.PublicKey = &piv.OpaquePublicKey{Algorithm: piv.AlgX25519, Raw: legacy.Raw}
			}
		}
	}
	if d.PublicKey == nil ||
		d.PublicKeySource == PublicKeySourceMetadata && d.KeyState != SlotStatePresent ||
		d.PublicKeySource != PublicKeySourceMetadata && d.PublicKeySource != PublicKeySourceStoredTemplate {
		return fmt.Errorf("slot %s: %w", d.Slot, ErrCertificateKeyUnavailable)
	}
	algorithm, err := piv.PublicKeyAlgorithm(d.PublicKey)
	if err != nil {
		return fmt.Errorf("slot %s: %w: %w", d.Slot, ErrCertificateKeyUnsupported, err)
	}
	if d.Metadata != nil && d.Metadata.Algorithm != "" && d.Metadata.Algorithm != KeyAlgorithmUnknown && d.Metadata.Algorithm != NormalizeKeyAlgorithm(algorithm) {
		return CertificateImportEvidenceError(fmt.Errorf("slot %s: stored public key algorithm disagrees with native metadata: %w", d.Slot, piv.ErrPublicKeyConflict))
	}
	certAlgorithm, err := piv.PublicKeyAlgorithm(key)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCertificateKeyUnsupported, err)
	}
	if algorithm != certAlgorithm || !piv.PublicKeysEqual(d.PublicKey, key) {
		return fmt.Errorf("slot %s: %w", d.Slot, ErrCertificateKeyMismatch)
	}
	return nil
}
