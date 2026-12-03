package adapters

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/piv"
)

func TestCertificateSnapshotValidation(t *testing.T) {
	d := SlotDescription{Slot: piv.SlotSignature, KeyState: SlotStateUnknown, CertState: SlotStateAbsent}
	if err := d.ValidateCertificateMutation(piv.SlotSignature); err != nil {
		t.Fatal(err)
	}
	if err := d.ValidateCertificateMutation(piv.SlotAuthentication); err == nil {
		t.Fatal("accepted inspection of another slot")
	}
	readErr := errors.New("read failed")
	d.CertError = readErr
	if err := d.ValidateCertificateMutation(d.Slot); !errors.Is(err, readErr) {
		t.Fatal("lost read error", err)
	}
	d.CertError = nil
	d.CertState = SlotStateUnknown
	if err := d.ValidateCertificateMutation(d.Slot); err == nil {
		t.Fatal("accepted unconfirmed certificate state")
	}
}

func TestCertificateKeyChecksNativeMetadata(t *testing.T) {
	curve := elliptic.P256()
	key := &ecdsa.PublicKey{Curve: curve, X: curve.Params().Gx, Y: curve.Params().Gy}
	d := SlotDescription{Slot: piv.SlotSignature, KeyState: SlotStateAbsent, CertState: SlotStateAbsent}
	if err := d.ValidateCertificateKey(key); !errors.Is(err, ErrCertificateSlotEmpty) || !errors.Is(err, ErrCertificateKeyUnavailable) || !errors.Is(err, piv.ErrPublicKeyNotFound) {
		t.Fatal("empty native slot lost its error classification", err)
	}
	d.KeyState = SlotStatePresent
	d.Metadata = &KeyMetadata{Algorithm: KeyAlgorithmECCP384}
	if err := d.ValidateCertificateKey(key); !errors.Is(err, ErrCertificateKeyUnavailable) || errors.Is(err, ErrCertificateSlotEmpty) {
		t.Fatal("unexpected error for metadata without a public key", err)
	}
	d.PublicKeySource, d.PublicKey = PublicKeySourceStoredTemplate, key
	if err := d.ValidateCertificateKey(key); !errors.Is(err, ErrCertificateKeyInconsistent) {
		t.Fatal("ignored metadata algorithm", err)
	}
	d.Metadata.Algorithm = KeyAlgorithmECCP256
	if err := d.ValidateCertificateKey(key); err != nil {
		t.Fatal(err)
	}
}
