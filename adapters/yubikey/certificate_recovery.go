package yubikey

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (w certificateWrite) recoverCertificate(client *piv.Client, slot piv.Slot, writeErr error) error {
	result := &adapters.CertificateReplacementError{Outcome: adapters.CertificateReplacementUnknown, Err: writeErr}
	tag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		result.RecoveryError = err
		return result
	}
	data, empty, err := readCertificateObjectForRecovery(slotStep(client, operation.Verify, "read after failed replacement", slot, tag), tag)
	switch {
	case err != nil:
		result.RecoveryError = fmt.Errorf("read after failed replacement: %w", err)
	case bytes.Equal(data, w.previousObject):
		result.Outcome = adapters.CertificatePreviousPreserved
	case empty:
		result.Outcome = adapters.CertificateReplacementAbsent
		if w.canRestore {
			w.restoreCertificate(client, slot, tag, result)
		}
	}
	return result
}

func readCertificateObjectForRecovery(client *piv.Client, tag uint) ([]byte, bool, error) {
	data, err := client.GetData(tag)
	if status, _ := piv.CommandResponseStatus(err); status == iso7816.SwFileNotFound || status == iso7816.SwReferencedDataNotFound {
		return nil, true, nil
	}
	return data, err == nil && bytes.Equal(data, []byte{0x53, 0x00}), err
}

func (w certificateWrite) restoreCertificate(client *piv.Client, slot piv.Slot, tag uint, result *adapters.CertificateReplacementError) {
	if err := slotStep(client, operation.Restore, "restore previous certificate", slot, tag).PutData(tag, w.previousObject); err != nil {
		result.RecoveryError = fmt.Errorf("the restore command returned %w", err)
	}
	data, empty, err := readCertificateObjectForRecovery(slotStep(client, operation.Verify, "verify restored certificate", slot, tag), tag)
	switch {
	case err != nil:
		result.Outcome = adapters.CertificateReplacementUnknown
		result.RecoveryError = errors.Join(result.RecoveryError, fmt.Errorf("verify restored certificate: %w", err))
	case bytes.Equal(data, w.previousObject):
		result.Outcome = adapters.CertificatePreviousRestored
	case empty:
		if result.RecoveryError == nil {
			result.RecoveryError = errors.New("certificate object is still empty after restoration")
		}
	default:
		result.Outcome = adapters.CertificateReplacementUnknown
		result.RecoveryError = errors.Join(result.RecoveryError, errors.New("unexpected certificate object after restoration"))
	}
}
