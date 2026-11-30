package slots

import (
	"context"
	"crypto"
	"errors"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/piv"
)

// MergePublicObjects combines two cached reads without hiding malformed or
// inaccessible copies. Stored templates take precedence over certificates.
func MergePublicObjects(first, second adapters.SlotDescription) adapters.SlotDescription {
	d := first
	d.PublicKeyError = errors.Join(first.PublicKeyError, second.PublicKeyError)
	compatible := first.PublicKey != nil && second.PublicKey != nil && piv.PublicKeysEqual(first.PublicKey, second.PublicKey)
	if first.PublicKey != nil && second.PublicKey != nil && !compatible {
		d.PublicKeyError = errors.Join(d.PublicKeyError, piv.ErrPublicKeyConflict)
	}
	preferSecond := second.PublicKey != nil && (d.PublicKey == nil ||
		second.PublicKeySource == adapters.PublicKeySourceStoredTemplate &&
			(d.PublicKeySource == adapters.PublicKeySourceCertificate || d.PublicKeyRecovered && !second.PublicKeyRecovered))
	if preferSecond {
		d.PublicKey, d.PublicKeySource, d.KeyAlgorithm = second.PublicKey, second.PublicKeySource, second.KeyAlgorithm
		d.PublicKeyRecovered = second.PublicKeyRecovered
		d.StoredTemplateKey = second.StoredTemplateKey
	}
	if compatible {
		otherKey := second.PublicKey
		if preferSecond {
			otherKey = first.PublicKey
		}
		if algorithm, err := piv.PublicKeyAlgorithm(otherKey); err == nil {
			d.PublicKey = RefinePublicKeyAlgorithm(d.PublicKey, algorithm)
			d.KeyAlgorithm = PublicKeyAlgorithmName(d.PublicKey)
		}
	}
	if first.ManagedKeyState == adapters.SlotStatePresent || second.ManagedKeyState == adapters.SlotStatePresent {
		d.ManagedKeyState = adapters.SlotStatePresent
	} else if first.ManagedKeyState == adapters.SlotStateError || second.ManagedKeyState == adapters.SlotStateError {
		d.ManagedKeyState = adapters.SlotStateError
	} else if first.ManagedKeyState == adapters.SlotStateUnknown || second.ManagedKeyState == adapters.SlotStateUnknown {
		d.ManagedKeyState = adapters.SlotStateUnknown
	}
	if first.CertState == adapters.SlotStateAbsent && second.CertState != "" && second.CertState != adapters.SlotStateAbsent {
		d.CertDER, d.CertLabel = second.CertDER, second.CertLabel
		d.CertRaw, d.CertSource = second.CertRaw, second.CertSource
		d.SetCertState(second.CertState, second.CertError)
		d.InvalidCertificatePayload = second.InvalidCertificatePayload
	}
	if d.KeyState == adapters.SlotStateUnknown {
		d.KeyUnknownReason = adapters.KeyUnknownReasonUnobservable
	}
	if first.KeyState == adapters.SlotStateError || second.KeyState == adapters.SlotStateError {
		d.SetKeyState(adapters.SlotStateError, errors.Join(first.KeyError, second.KeyError))
	}
	return d
}

// ResolvedPublicKey rejects ambiguous or malformed evidence. DescribeSlot can
// still expose an authoritative metadata key alongside PublicKeyError.
func ResolvedPublicKey(d adapters.SlotDescription) (crypto.PublicKey, error) {
	if d.PublicKeyError != nil {
		return nil, d.PublicKeyError
	}
	if d.KeyError != nil {
		return nil, d.KeyError
	}
	if d.PublicKey != nil {
		return d.PublicKey, nil
	}
	return nil, piv.ErrPublicKeyNotFound
}

// RefinePublicKeyAlgorithm resolves a legacy unmarked 32-byte template using
// an independent Ed25519 or X25519 observation. It does not mutate the input.
func RefinePublicKeyAlgorithm(publicKey crypto.PublicKey, algorithm byte) crypto.PublicKey {
	key, ok := publicKey.(*piv.OpaquePublicKey)
	if ok && key != nil && key.Algorithm == 0 && (algorithm == piv.AlgEd25519 || algorithm == piv.AlgX25519) {
		return &piv.OpaquePublicKey{Algorithm: algorithm, Raw: key.Raw}
	}
	return publicKey
}

// ReadWithTransaction groups related reads using the current applet selection.
func ReadWithTransaction[T any](session *adapters.Session, read func(*adapters.Session) (T, error)) (T, error) {
	var value T
	if err := requireSessionClient(session); err != nil {
		return value, err
	}
	err := session.Client.WithTransaction(context.Background(), func(client *piv.Client) error {
		scoped := *session
		scoped.Client = client
		var err error
		value, err = read(&scoped)
		return err
	})
	return value, err
}
