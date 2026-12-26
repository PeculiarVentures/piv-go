package sim

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"time"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// Spec describes the initial contents of a virtual card. A zero serial generates
// a random serial. Unspecified slots and objects use the model's defaults.
// Supply credentials separately to Create.
type Spec struct {
	Model   string
	Serial  uint32
	Slots   map[piv.Slot]Slot
	Objects map[uint][]byte
	Retries Retries
}

// Slot seeds a private key, a certificate, or a generated key and its
// matching synthetic certificate. Key is a piv.Alg* identifier. Certificate is
// DER and may be supplied on its own. X25519 keys use key-only seeding.
type Slot struct {
	Key                  byte
	Certificate          []byte
	SyntheticCertificate bool
}

func (s Slot) empty() bool {
	return s.Key == 0 && len(s.Certificate) == 0 && !s.SyntheticCertificate
}

// Retries configures the initial counters. Nil entries use model defaults.
type Retries struct {
	PIN *Retry
	PUK *Retry
	MGM *Retry
}

// Retry sets the limit and remaining attempts for one credential. Max zero
// uses the model's default limit. Left zero starts with a blocked credential.
type Retry struct {
	Max  int `json:"max,omitempty"`
	Left int `json:"left"`
}

func initialState(ctx context.Context, p profile.Profile, spec Spec, creds *Credentials) (profile.State, error) {
	state := p.NewState()
	if creds == nil {
		creds = factoryCredentials(p)
	}
	if err := fillCredentials(p, &state, creds); err != nil {
		return profile.State{}, err
	}
	if err := seedRetries(p, spec.Retries, &state); err != nil {
		return profile.State{}, err
	}

	// Fusion mirrors can refer to the same cell as the standard object ID.
	// Track each seeded cell so aliases cannot overwrite each other.
	seeded := make(map[string]bool)
	for _, id := range slices.Sorted(maps.Keys(spec.Objects)) {
		binding, err := publicBinding(p, id)
		if err != nil {
			return profile.State{}, err
		}
		data := spec.Objects[id]
		cell := profile.Cell{Present: len(data) != 0, Data: data}
		if !cell.Present {
			cell.Data = nil
		}
		if err := setInitialCell(p, &state, seeded, binding, cell); err != nil {
			return profile.State{}, err
		}
	}

	var issuer *ecdsa.PrivateKey
	for _, slot := range slices.Sorted(maps.Keys(spec.Slots)) {
		if err := ctx.Err(); err != nil {
			return profile.State{}, err
		}
		if err := seedSlot(p, &state, seeded, slot, spec.Slots[slot], &issuer); err != nil {
			return profile.State{}, fmt.Errorf("sim: slot %s: %w", slot, err)
		}
	}
	return state, profile.Validate(p, state)
}

func seedRetries(p profile.Profile, retries Retries, state *profile.State) error {
	for _, field := range []struct {
		name   string
		limits profile.RetryLimits
		input  *Retry
		target *profile.Retry
	}{
		{"PIN", p.PIN, retries.PIN, &state.PIN},
		{"PUK", p.PUK, retries.PUK, &state.PUK},
		{"MGM", p.MGM, retries.MGM, &state.MGM},
	} {
		limit, left := field.limits.Default, field.limits.Default
		if field.input != nil {
			left = field.input.Left
			if field.input.Max != 0 {
				limit = field.input.Max
			}
			if field.limits.Max == 0 || limit < field.limits.Min || limit > field.limits.Max || left < 0 || left > limit {
				return fmt.Errorf("sim: %s retry settings are outside model limits", field.name)
			}
		}
		field.target.Max = limit
		field.target.Left = left
		field.target.Blocked = limit != 0 && left == 0
	}
	return nil
}

func publicBinding(p profile.Profile, id uint) (profile.Binding, error) {
	if id <= 0xffffffff {
		binding, ok := p.Binding(appletAddress(p, profile.PIV, profile.PIVData, iso7816.EncodeTag(id)))
		if ok && binding.Kind != profile.Computed {
			return binding, nil
		}
	}
	return profile.Binding{}, fmt.Errorf("sim: model does not support seeding object %X", id)
}

func setInitialCell(p profile.Profile, state *profile.State, seeded map[string]bool, binding profile.Binding, cell profile.Cell) error {
	if seeded[binding.Cell] {
		return fmt.Errorf("sim: object %s shares storage with an already seeded object", binding.Address.Selector)
	}
	if err := profile.ValidateCell(p.Cells[binding.Cell], cell); err != nil {
		return fmt.Errorf("sim: object %s: %w", binding.Address.Selector, err)
	}
	cell.Data = bytes.Clone(cell.Data)
	state.Cells[binding.Cell] = cell
	seeded[binding.Cell] = true
	return nil
}

func seedSlot(p profile.Profile, state *profile.State, seeded map[string]bool, slot piv.Slot, contents Slot, issuer **ecdsa.PrivateKey) error {
	if contents.empty() {
		return errors.New("specify a key or certificate")
	}
	certID, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return err
	}
	binding, err := publicBinding(p, certID)
	if err != nil {
		return err
	}
	if contents.SyntheticCertificate {
		switch contents.Key {
		case 0:
			return errors.New("a synthetic certificate requires a key")
		case piv.AlgX25519:
			return errors.New("seed X25519 as key-only because synthetic certificates require RSA, ECDSA, or Ed25519")
		}
	}
	if contents.Key != 0 && len(contents.Certificate) != 0 {
		return errors.New("a supplied certificate can only seed a certificate-only slot")
	}
	if (len(contents.Certificate) != 0 || contents.SyntheticCertificate) && seeded[binding.Cell] {
		return errors.New("certificate object was already seeded")
	}

	der := contents.Certificate
	if len(der) != 0 {
		if len(der) > p.Cells[binding.Cell].MaxSize {
			return errors.New("certificate exceeds the model's size limit")
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			return errors.New("invalid certificate DER")
		}
	}
	if contents.Key != 0 {
		public, err := seedKey(p, state, slot, contents.Key)
		if err != nil {
			return err
		}
		if contents.SyntheticCertificate {
			if *issuer == nil {
				*issuer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					return fmt.Errorf("generate synthetic certificate issuer: %w", err)
				}
			}
			der, err = syntheticCertificate(slot, public, *issuer)
			if err != nil {
				return fmt.Errorf("issue synthetic certificate: %w", err)
			}
		}
	}
	if len(der) != 0 {
		return setInitialCell(p, state, seeded, binding, profile.CertificateCell(der))
	}
	return nil
}

func seedKey(p profile.Profile, state *profile.State, slot piv.Slot, algorithm byte) (crypto.PublicKey, error) {
	if p.Driver == profile.FusionDriver {
		return seedFusionKey(p, state, slot, algorithm)
	}
	if _, ok := state.Slots[byte(slot)]; !ok || !slices.Contains(p.YubiKeyAlgorithms, algorithm) {
		return nil, fmt.Errorf("model does not support algorithm %02X in this slot", algorithm)
	}
	key, err := cardcrypto.Generate(profile.YubiKeyCryptoAlgorithm(algorithm))
	if err != nil {
		return nil, err
	}
	_, err = yubiKeyInstallKey(p, state, slot, profile.Slot{
		Algorithm: algorithm, PINPolicy: profile.YubiKeyDefaultPINPolicy(slot), TouchPolicy: piv.TouchPolicyNever,
	}, key)
	return key.Public(), err
}

func seedFusionKey(p profile.Profile, state *profile.State, slot piv.Slot, algorithm byte) (crypto.PublicKey, error) {
	if algorithm == piv.AlgRSA1024 {
		return nil, errors.New("model does not support seeding RSA-1024")
	}
	tag := profile.FusionKeyTag(byte(slot))
	keyType := profile.FusionCryptoAlgorithm(algorithm)
	imported := piv.IsRetiredSlot(slot) || keyType == ""
	if imported && p.FusionSupportsImport(tag) {
		keyType = profile.FusionImportAlgorithm(algorithm)
	} else if imported {
		keyType = ""
	}
	if keyType == "" {
		return nil, fmt.Errorf("model does not support algorithm %02X in this slot", algorithm)
	}
	key, err := cardcrypto.Generate(keyType)
	if err != nil {
		return nil, err
	}
	der, err := key.MarshalPKCS8()
	if err != nil {
		return nil, err
	}
	setFusionGenerationObject(state, tag, profile.FusionGenerationObject{
		FusionGenerationState: profile.FusionGenerationState{PrivatePresent: true, PublicPresent: true},
		Algorithm:             algorithm,
		PrivateKeyPKCS8:       der,
		Imported:              imported,
	})
	return key.Public(), nil
}

func syntheticCertificate(slot piv.Slot, public crypto.PublicKey, key *ecdsa.PrivateKey) ([]byte, error) {
	issuer := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Synthetic PIV emulator issuer"},
		PublicKey: key.Public(),
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(int64(slot)),
		Subject:      pkix.Name{CommonName: "Synthetic PIV emulator slot " + slot.String()},
		NotBefore:    time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2099, time.January, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	return x509.CreateCertificate(rand.Reader, certificate, issuer, public, key)
}
