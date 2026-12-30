package fusion

import (
	"crypto"
	"errors"
	"fmt"
	"reflect"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (Driver) NewState(_ profile.Profile, s *profile.State) {
	s.Cells["label"] = profile.Cell{Present: true, Data: defaultLabel()}
	for _, slot := range profile.PrimarySlots() {
		s.Slots[slot] = profile.Slot{PrivateKey: "unknown"}
	}
}

func defaultLabel() []byte {
	const label = "eToken Fusion NFC PIV"
	// The label descriptor and outer object retain the observed shape.
	value := make([]byte, 62)
	copy(value, []byte{0x80, 0x00, 0x11, 0x01, byte(len(label))})
	copy(value[5:], label)
	return iso7816.EncodeTLV(0x53, value)
}

func (d Driver) Provision(base profile.Profile, state *profile.State, slot piv.Slot, algorithm byte) (crypto.PublicKey, error) {
	p := modelDefinition{Profile: base, parameters: d.parameters}
	if algorithm == piv.AlgRSA1024 {
		return nil, errors.New("model does not support seeding RSA-1024")
	}
	tag := keyTag(byte(slot))
	keyType := generationAlgorithm(algorithm)
	imported := piv.IsRetiredSlot(slot) || keyType == ""
	if imported && p.supportsImport(tag) {
		keyType = importAlgorithm(algorithm)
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
	setGenerationObject(state, tag, profile.FusionGenerationObject{
		FusionGenerationState: profile.FusionGenerationState{PrivatePresent: true, PublicPresent: true},
		Algorithm:             algorithm,
		PrivateKeyPKCS8:       der,
		Imported:              imported,
	})
	return key.Public(), nil
}

func (d Driver) ValidateState(base profile.Profile, s profile.State) error {
	if len(s.Vendor) != 0 {
		return errors.New("state has unsupported vendor payload")
	}
	p := modelDefinition{Profile: base, parameters: d.parameters}
	slots := profile.PrimarySlots()
	if len(s.Slots) != len(slots) {
		return errors.New("state cells or slots do not match model")
	}
	for _, slot := range slots {
		if !reflect.DeepEqual(s.Slots[slot], profile.Slot{PrivateKey: "unknown"}) {
			return errors.New("state.Slots has invalid private key state")
		}
	}
	if s.ManagementAlgorithm != 0 || s.ManagementKey != nil || s.ManagementTouchPolicy != 0 {
		return errors.New("state has unsupported native management credentials")
	}
	for tag, object := range s.FusionGeneration {
		if !p.lifecycle || !resettableGenerationTag(tag) {
			return errors.New("state.FusionGeneration has an invalid object")
		}
		if object.Incomplete {
			if !p.keyOperations || tag != generationTag(byte(piv.SlotAuthentication)) || object.Algorithm != piv.AlgECCP384 ||
				object.PrivatePresent || object.PublicPresent || object.Imported || len(object.PrivateKeyPKCS8) != 0 {
				return errors.New("state.FusionGeneration has an invalid incomplete key state")
			}
			continue
		}
		if !object.PrivatePresent && !object.PublicPresent {
			return errors.New("state.FusionGeneration has an invalid object")
		}
		algorithm := generationAlgorithm(object.Algorithm)
		validTag := generationTag(byte(tag)+0x90) == tag
		if object.Imported {
			validTag = p.supportsImport(tag)
			algorithm = importAlgorithm(object.Algorithm)
		}
		if !p.keyOperations || algorithm == "" || !validTag ||
			object.PrivatePresent != (len(object.PrivateKeyPKCS8) != 0) {
			return errors.New("state.FusionGeneration has invalid key state")
		}
		if object.PrivatePresent {
			if _, err := restorePrivateKey(object); err != nil {
				return errors.New("state.FusionGeneration has an invalid private key")
			}
		}
	}
	return nil
}
