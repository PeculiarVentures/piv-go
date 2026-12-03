package yubikey

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrKeyMutationUnsupported reports a key, policy or slot that the known
// device version cannot generate or import.
var ErrKeyMutationUnsupported = errors.New("unsupported YubiKey key operation")

// preflightKeyMutation rejects documented firmware limitations before touching
// either public object. ML-DSA import requires a PIV applet version with
// vendor-documented support before the card command is attempted.
func (a *Adapter) preflightKeyMutation(session *adapters.Session, slot piv.Slot, algorithm, pinPolicy, touchPolicy byte, generate bool) error {
	// YubiKey Manager gates generation and import for these algorithms at
	// 5.7.0. The Technical Manual's command examples describe 5.7.4.
	newAlgorithm := algorithm == piv.AlgRSA3072 || algorithm == piv.AlgRSA4096 ||
		algorithm == piv.AlgEd25519 || algorithm == piv.AlgX25519
	pqAlgorithm := piv.IsMLDSAAlgorithm(algorithm) || piv.IsMLKEMAlgorithm(algorithm)
	explicitPolicy := pinPolicy != piv.PinPolicyDefault || touchPolicy != piv.TouchPolicyDefault
	rsaGeneration := generate && (algorithm == piv.AlgRSA1024 || algorithm == piv.AlgRSA2048)
	fipsSensitive := algorithm == piv.AlgRSA1024 || algorithm == piv.AlgX25519 || pinPolicy == piv.PinPolicyNever
	if !rsaGeneration && !newAlgorithm && !pqAlgorithm && !explicitPolicy && !piv.IsRetiredSlot(slot) && algorithm != piv.AlgECCP384 && !fipsSensitive {
		return nil
	}

	version, err := readVersion(session.Client)
	if err != nil && !isMetadataUnsupported(err) {
		return fmt.Errorf("read PIV applet version: %w", err)
	}
	parts, _ := parseFirmwareVersion(version)
	if !generate && piv.IsMLDSAAlgorithm(algorithm) && (err != nil || parts[0] < 6) {
		return fmt.Errorf("%w: ML-DSA import requires a PIV applet reporting version 6.0.0 or later (reported %q)", ErrKeyMutationUnsupported, version)
	}
	source := "PIV applet version"
	if err != nil || parts[0] == 1 {
		// On NEO, PIV GET VERSION can report the applet version 1.x.
		// OTP status is a separate hint about the device generation.
		version, err = a.OTPStatusVersion(session)
		if errors.Is(err, ErrPIVRestore) {
			return err
		}
		if err != nil {
			return nil
		}
		parts, _ = parseFirmwareVersion(version)
		source = "OTP status"
	}

	major, minor, patch := parts[0], parts[1], parts[2]
	if major < 3 {
		return nil
	}
	deviceVersion := fmt.Sprintf("%s %s", source, version)
	switch {
	case rsaGeneration && major == 4 && (minor == 2 || minor == 3 && patch < 5):
		return fmt.Errorf("%w: RSA generation is unavailable on firmware 4.2.0 through 4.3.4 (%s)", ErrKeyMutationUnsupported, deviceVersion)
	case major == 3 && algorithm == piv.AlgECCP384:
		return fmt.Errorf("%w (%s)", ErrP384Unsupported, deviceVersion)
	case major == 3 && piv.IsRetiredSlot(slot):
		return fmt.Errorf("%w: retired slots require firmware 4.0 or later (%s)", ErrKeyMutationUnsupported, deviceVersion)
	case major == 3 && explicitPolicy:
		return fmt.Errorf("%w: explicit PIN and touch policies require firmware 4.0 or later (%s)", ErrKeyMutationUnsupported, deviceVersion)
	case major == 4 && minor < 3 && touchPolicy == piv.TouchPolicyCached:
		return fmt.Errorf("%w: cached touch policy requires firmware 4.3 or later (%s)", ErrKeyMutationUnsupported, deviceVersion)
	case newAlgorithm && (major < 5 || major == 5 && minor < 7):
		return fmt.Errorf("%w: algorithm 0x%02X requires firmware 5.7 or later (%s)", ErrKeyMutationUnsupported, algorithm, deviceVersion)
	case pqAlgorithm && (major < 5 || major == 5 && minor <= 8):
		return fmt.Errorf("%w: algorithm 0x%02X requires PQC-capable firmware (%s)", ErrKeyMutationUnsupported, algorithm, deviceVersion)
	}
	if fipsSensitive {
		// The vendor SDK identifies YubiKey 4 FIPS by its 4.4.x firmware.
		fips := major == 4 && minor == 4
		if major > 5 || major == 5 && minor >= 7 {
			fips, err = readPIVFIPSIdentity(session.Client)
			if err != nil {
				return fmt.Errorf("identify YubiKey PIV FIPS variant: %w", err)
			}
		}
		if fips {
			if algorithm == piv.AlgRSA1024 || algorithm == piv.AlgX25519 {
				return fmt.Errorf("%w: algorithm 0x%02X is unavailable on YubiKey FIPS (%s)", ErrKeyMutationUnsupported, algorithm, deviceVersion)
			}
			return fmt.Errorf("%w: PIN policy Never is unavailable on YubiKey FIPS (%s)", ErrKeyMutationUnsupported, deviceVersion)
		}
	}
	return nil
}
