package slots

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// DescribeSlot returns a slot description using either an adapter override or
// the standard PIV data objects.
func DescribeSlot(runtime *adapters.Runtime, slot piv.Slot) (adapters.SlotDescription, error) {
	if runtime == nil || runtime.Session == nil {
		return adapters.SlotDescription{}, fmt.Errorf("adapters: session is required")
	}
	return DescribeSlotWithSession(runtime.Session, runtime.Adapter, slot)
}

// DescribeSlotWithSession returns a slot description using an explicit session and adapter pair.
func DescribeSlotWithSession(session *adapters.Session, adapter adapters.Adapter, slot piv.Slot) (adapters.SlotDescription, error) {
	if inspector, ok := adapter.(adapters.SlotInspector); ok {
		session.Observe(adapters.LogLevelDebug, adapter, "describe-slot", "using adapter-specific slot inspection for %s", slot)
		description, err := inspector.DescribeSlot(session, slot)
		if err == nil && description.Slot == 0 {
			description.Slot = slot
		}
		return description, err
	}
	session.Observe(adapters.LogLevelDebug, adapter, "describe-slot", "falling back to standard slot inspection for %s", slot)
	return describeStandardSlot(session, slot)
}

// PublicKeyAlgorithmName returns a human-readable name for a public key.
func PublicKeyAlgorithmName(publicKey crypto.PublicKey) string {
	switch key := publicKey.(type) {
	case *ecdsa.PublicKey:
		if key == nil || key.Curve == nil {
			return "ecdsa-unknown"
		}
		switch key.Curve {
		case elliptic.P256():
			return "eccp256"
		case elliptic.P384():
			return "eccp384"
		case elliptic.P521():
			return "eccp521"
		default:
			return fmt.Sprintf("ecdsa-%s", key.Curve.Params().Name)
		}
	case *rsa.PublicKey:
		switch bits := key.N.BitLen(); {
		case bits <= 1024:
			return "rsa1024"
		case bits <= 2048:
			return "rsa2048"
		case bits <= 3072:
			return "rsa3072"
		case bits <= 4096:
			return "rsa4096"
		default:
			return fmt.Sprintf("rsa%d", bits)
		}
	case *piv.OpaquePublicKey:
		return opaquePublicKeyAlgorithmName(key.Algorithm, publicKey)
	case piv.OpaquePublicKey:
		return opaquePublicKeyAlgorithmName(key.Algorithm, publicKey)
	default:
		return fmt.Sprintf("%T", publicKey)
	}
}

// opaquePublicKeyAlgorithmName resolves the display name of a YubiKey 6
// opaque public key from its algorithm identifier.
func opaquePublicKeyAlgorithmName(algorithm byte, publicKey crypto.PublicKey) string {
	if name := adapters.NormalizeKeyAlgorithm(algorithm); name != adapters.KeyAlgorithmUnknown {
		return string(name)
	}
	return fmt.Sprintf("%T", publicKey)
}

// CertificateSummary returns a compact label for a parsed certificate.
func CertificateSummary(cert *x509.Certificate) string {
	if cert.Subject.CommonName != "" {
		return fmt.Sprintf("CN=%s", cert.Subject.CommonName)
	}
	if subject := cert.Subject.String(); subject != "" {
		return subject
	}
	return cert.SerialNumber.Text(16)
}

func describeStandardSlot(session *adapters.Session, slot piv.Slot) (adapters.SlotDescription, error) {
	if err := requireSessionClient(session); err != nil {
		return adapters.SlotDescription{}, err
	}
	tag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return adapters.SlotDescription{}, err
	}
	data, readErr := session.Client.GetData(tag)
	description := DescribeDataObject(data, readErr)
	description.Slot = slot
	return description, nil
}

// DescribeDataObject interprets one GET DATA response as both the stored key
// and certificate view. It is also used for vendor mirror objects.
func DescribeDataObject(data []byte, readErr error) (d adapters.SlotDescription) {
	defer func() {
		if d.ManagedKeyState == "" {
			switch {
			case d.KeyState == adapters.SlotStateError:
				d.ManagedKeyState = adapters.SlotStateError
			case d.PublicKey == nil && d.CertState == adapters.SlotStateAbsent:
				d.ManagedKeyState = adapters.SlotStateAbsent
			default:
				d.ManagedKeyState = adapters.SlotStateUnknown
			}
		}
		d.PublicKeyError = errors.Join(d.PublicKeyError, d.KeyError, d.CertError)
		if d.PublicKeyError != nil && readErr == nil && !errors.Is(d.PublicKeyError, piv.ErrPublicKeyConflict) {
			d.PublicKeyError = errors.Join(piv.ErrMalformedPublicObject, d.PublicKeyError)
		}
	}()
	d = publicObjectDescription()
	if readErr != nil {
		if isKeyNotFound(readErr) {
			d.SetCertState(adapters.SlotStateAbsent, nil)
		} else {
			d.SetKeyState(adapters.SlotStateError, readErr)
			d.SetCertState(adapters.SlotStateError, readErr)
		}
		return d
	}
	if err := describeCertificateObject(&d, data); err != nil {
		d.SetKeyState(adapters.SlotStateError, err)
		d.SetCertState(adapters.SlotStateError, err)
	}
	return d
}

func publicObjectDescription() adapters.SlotDescription {
	d := adapters.SlotDescription{KeyAlgorithm: "-", CertLabel: "-"}
	d.SetKeyState(adapters.SlotStateUnknown, nil)
	d.KeyUnknownReason = adapters.KeyUnknownReasonUnobservable
	return d
}

func describeCertificateObject(d *adapters.SlotDescription, data []byte) error {
	outer, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return err
	}
	if len(outer) != 1 || outer[0].Tag != 0x53 {
		return fmt.Errorf("piv: expected one slot data object tag 0x53")
	}
	inner, err := iso7816.ParseAllTLV(outer[0].Value)
	if err != nil {
		return err
	}
	if iso7816.FindTag(inner, 0x81) != nil {
		return fmt.Errorf("piv: library public key object in certificate storage")
	}
	cert := iso7816.FindTag(inner, 0x70)
	if cert != nil {
		d.CertRaw = cert.Value
		d.CertSource = adapters.CertificateSourceStandard
	}
	seen := map[uint]bool{}
	for _, field := range inner {
		if seen[field.Tag] {
			return fmt.Errorf("piv: duplicate public object tag %X", field.Tag)
		}
		seen[field.Tag] = true
		switch field.Tag {
		case 0x7F49, 0x70, 0x72:
		case 0x80:
			if len(field.Value) != 1 {
				return fmt.Errorf("piv: invalid public object algorithm")
			}
		case 0x71:
			if cert == nil && (len(field.Value) != 1 || field.Value[0] > 1) {
				return fmt.Errorf("piv: unsupported certificate CertInfo %X", field.Value)
			}
		case 0xFE:
			if len(field.Value) != 0 {
				return fmt.Errorf("piv: invalid error detection code")
			}
		default:
			return fmt.Errorf("piv: unsupported slot object tag 0x%X", field.Tag)
		}
	}
	if seen[0x80] && !seen[0x7F49] {
		err := fmt.Errorf("piv: public object algorithm without a public key template")
		if cert == nil {
			return err
		}
		d.SetKeyState(adapters.SlotStateError, err)
	}
	if seen[0x7F49] {
		key, keyErr := piv.ParsePublicKeyObject(data)
		if keyErr != nil {
			d.SetKeyState(adapters.SlotStateError, keyErr)
		} else {
			setStoredPublicKey(d, key)
		}
	}
	if cert == nil {
		d.SetCertState(adapters.SlotStateAbsent, nil)
		return nil
	}
	der, err := piv.ParseCertificateObjectDER(data)
	if err != nil {
		d.SetCertState(adapters.SlotStateError, err)
		return nil
	}
	d.CertDER = der
	certKey, certLabel, err := certificatePublicKeyAndLabel(der)
	if err != nil {
		d.SetCertState(adapters.SlotStateError, err)
		return nil
	}
	d.SetCertState(adapters.SlotStatePresent, nil)
	d.CertLabel = certLabel
	if d.PublicKey == nil {
		d.PublicKey = certKey
		d.PublicKeySource = adapters.PublicKeySourceCertificate
		d.KeyAlgorithm = PublicKeyAlgorithmName(certKey)
	} else if !piv.PublicKeysEqual(d.PublicKey, certKey) {
		d.PublicKeyError = piv.ErrPublicKeyConflict
	} else if algorithm, err := piv.PublicKeyAlgorithm(certKey); err == nil {
		d.PublicKey = RefinePublicKeyAlgorithm(d.PublicKey, algorithm)
		d.KeyAlgorithm = PublicKeyAlgorithmName(d.PublicKey)
	}
	return nil
}

func setStoredPublicKey(d *adapters.SlotDescription, key crypto.PublicKey) {
	// A persisted copy can survive changes to the associated private key.
	d.ManagedKeyState = adapters.SlotStatePresent
	d.PublicKey = key
	d.PublicKeySource = adapters.PublicKeySourceStoredTemplate
	d.KeyAlgorithm = PublicKeyAlgorithmName(key)
}

// DescribeStandaloneDataObject interprets a read from a location reserved for
// the library's version-marked public-key object. Certificate fields remain
// unset because this location provides no certificate evidence.
func DescribeStandaloneDataObject(data []byte, readErr error) (d adapters.SlotDescription) {
	d = publicObjectDescription()
	if readErr != nil {
		if isKeyNotFound(readErr) {
			d.ManagedKeyState = adapters.SlotStateAbsent
		} else {
			d.ManagedKeyState = adapters.SlotStateError
			d.SetKeyState(adapters.SlotStateError, readErr)
			d.PublicKeyError = readErr
		}
		return d
	}
	key, err := piv.ParseManagedPublicKeyObject(data)
	switch {
	case err == nil:
		setStoredPublicKey(&d, key)
	case errors.Is(err, piv.ErrPublicKeyNotFound):
		d.ManagedKeyState = adapters.SlotStateAbsent
	default:
		d.ManagedKeyState = adapters.SlotStateError
		d.SetKeyState(adapters.SlotStateError, err)
		d.PublicKeyError = err
	}
	return d
}

func certificatePublicKeyAndLabel(der []byte) (crypto.PublicKey, string, error) {
	cert, x509Err := x509.ParseCertificate(der)
	if x509Err == nil && cert.PublicKey != nil && !internalutil.IsNativeMLDSAPublicKey(cert.PublicKey) {
		return cert.PublicKey, CertificateSummary(cert), nil
	}
	// Keep the PIV key representation and profile checks across Go versions.
	pq, pqErr := piv.ParseMLDSACertificateDER(der)
	if pqErr == nil {
		label := "ML-DSA certificate"
		if cert != nil {
			label = CertificateSummary(cert)
		}
		return &piv.OpaquePublicKey{Algorithm: pq.Algorithm, Raw: append([]byte(nil), pq.PublicKey...)}, label, nil
	}
	if x509Err != nil {
		return nil, "", x509Err
	}
	return nil, "", fmt.Errorf("piv: unsupported certificate public key")
}

// isKeyNotFound identifies 6A82/6A88 GET DATA statuses. They prove public
// object absence, but cannot establish private-key absence.
func isKeyNotFound(err error) bool {
	if err == nil {
		return false
	}
	return iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound)
}

func requireSessionClient(session *adapters.Session) error {
	if session == nil {
		return fmt.Errorf("adapters: nil session")
	}
	if session.Client == nil {
		return fmt.Errorf("adapters: session client is required")
	}
	return nil
}
