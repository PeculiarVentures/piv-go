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

// ValidateCertificateKey checks the new certificate's public component against
// both public copies and native metadata, including metadata lacking a key field.
func (d SlotDescription) ValidateCertificateKey(key crypto.PublicKey) error {
	if d.KeyState == SlotStateAbsent {
		return fmt.Errorf("adapters: slot %s has no private key for the certificate: %w", d.Slot, piv.ErrPublicKeyNotFound)
	}
	algorithm, err := piv.PublicKeyAlgorithm(key)
	if err != nil {
		return err
	}
	if d.PublicKey != nil && !piv.PublicKeysEqual(d.PublicKey, key) {
		return piv.ErrPublicKeyConflict
	}
	if d.Metadata != nil && d.Metadata.Algorithm != "" && d.Metadata.Algorithm != KeyAlgorithmUnknown && d.Metadata.Algorithm != NormalizeKeyAlgorithm(algorithm) {
		return fmt.Errorf("adapters: certificate algorithm does not match slot metadata: %w", piv.ErrPublicKeyConflict)
	}
	return nil
}
