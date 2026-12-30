package yubikey

import (
	"crypto"
	"errors"
	"fmt"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (d Driver) NewState(common profile.Profile, s *profile.State) {
	p := model{Profile: common, parameters: d.parameters}
	keyState := "unknown"
	if len(p.algorithms) != 0 {
		keyState = profile.Absent
	}
	for _, slot := range userSlots(p) {
		s.Slots[slot] = profile.Slot{PrivateKey: keyState}
	}
}

// UpgradeSnapshot fills absent standalone cells in snapshots that predate
// legacy YubiKey standalone storage. Both states must have the old layout.
func (d Driver) UpgradeSnapshot(common profile.Profile, initial, current *profile.State) {
	p := model{Profile: common, parameters: d.parameters}
	if !p.usesLegacyCrypto() {
		return
	}
	slots := userSlots(p)
	// The v0.11.0 layout held CHUID and one certificate cell per user slot.
	oldCellCount := 1 + len(slots)
	if len(initial.Cells) != oldCellCount || len(current.Cells) != oldCellCount {
		return
	}
	for _, slot := range slots {
		id := publicKeyCellID(slot)
		_, initialHasCell := initial.Cells[id]
		_, currentHasCell := current.Cells[id]
		if initialHasCell || currentHasCell {
			return
		}
	}
	for _, slot := range slots {
		id := publicKeyCellID(slot)
		initial.Cells[id] = profile.Cell{}
		current.Cells[id] = profile.Cell{}
	}
}

func (d Driver) Provision(common profile.Profile, s *profile.State, slot piv.Slot, algorithm byte) (crypto.PublicKey, error) {
	p := model{Profile: common, parameters: d.parameters}
	if _, ok := s.Slots[byte(slot)]; !ok || !slices.Contains(p.algorithms, algorithm) {
		return nil, fmt.Errorf("model does not support algorithm %02X in this slot", algorithm)
	}
	key, err := cardcrypto.Generate(cryptoAlgorithm(algorithm))
	if err != nil {
		return nil, err
	}
	_, err = installKey(p, s, slot, profile.Slot{
		Algorithm: algorithm, PINPolicy: defaultPINPolicy(slot), TouchPolicy: piv.TouchPolicyNever,
	}, key)
	return key.Public(), err
}

func (d Driver) ValidateState(common profile.Profile, s profile.State) error {
	p := model{Profile: common, parameters: d.parameters}
	if len(s.Vendor) != 0 {
		return errors.New("state has unsupported vendor data")
	}
	slots := userSlots(p)
	if len(s.Slots) != len(slots) {
		return errors.New("state cells or slots do not match model")
	}
	for _, slot := range slots {
		if !validSlot(p, s.Slots[slot]) {
			return errors.New("state.Slots has invalid private key state")
		}
	}
	if len(s.FusionGeneration) != 0 {
		return errors.New("state.FusionGeneration has an invalid object")
	}
	if s.ManagementTouchPolicy != 0 && (!p.supportsManagementTouch() || s.ManagementTouchPolicy != piv.TouchPolicyAlways) {
		return errors.New("state management touch policy is invalid")
	}
	if len(p.algorithms) != 0 {
		size := profile.ManagementKeySize(s.ManagementAlgorithm)
		if size == 0 || len(s.ManagementKey) != size ||
			p.usesLegacyCrypto() && s.ManagementAlgorithm != piv.Alg3DES {
			return errors.New("state management key is invalid")
		}
	} else if s.ManagementAlgorithm != 0 || s.ManagementKey != nil {
		return errors.New("state has unsupported native management credentials")
	}
	return nil
}

func userSlots(p model) []byte {
	slots := profile.PrimarySlots()
	if len(p.algorithms) != 0 && !(p.usesLegacyCrypto() && p.Firmware[0] == 3) {
		for slot := byte(0x82); piv.IsRetiredSlot(piv.Slot(slot)); slot++ {
			slots = append(slots, slot)
		}
	}
	return slots
}

func validSlot(p model, slot profile.Slot) bool {
	if slot.PrivateKey != "present" {
		expected := "unknown"
		if len(p.algorithms) != 0 {
			expected = profile.Absent
		}
		return slot.PrivateKey == expected && slot.Algorithm == 0 && slot.PublicKey == nil &&
			slot.PINPolicy == 0 && slot.TouchPolicy == 0 && !slot.Imported && slot.PrivateKeyPKCS8 == nil
	}
	if !slices.Contains(p.algorithms, slot.Algorithm) ||
		slot.Imported && !p.importsAlgorithm(slot.Algorithm) ||
		slot.PINPolicy < piv.PinPolicyNever || slot.PINPolicy > piv.PinPolicyAlways ||
		slot.TouchPolicy < piv.TouchPolicyNever || slot.TouchPolicy > piv.TouchPolicyCached {
		return false
	}
	if len(slot.PublicKey) == 0 || slot.PublicKey[0] != 0x7f {
		return false
	}
	if _, ok := profile.FixedTLV(slot.PublicKey[1:], 0x49); !ok {
		return false
	}
	payload := append(iso7816.EncodeTLV(0x80, []byte{slot.Algorithm}), slot.PublicKey...)
	public, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, payload))
	if err != nil {
		return false
	}
	if legacyX25519MetadataOnly(p, slot) {
		return true
	}
	if !p.retainsPrivateKey(slot.Algorithm) {
		return slot.PrivateKeyPKCS8 == nil
	}
	key, err := restorePrivateKey(slot)
	return err == nil && piv.PublicKeysEqual(key.Public(), public)
}

// Earlier 5.7.3 snapshots stored X25519 public metadata before agreement was
// modeled. Keep that slot readable until a new key supplies private material.
func legacyX25519MetadataOnly(p model, slot profile.Slot) bool {
	return p.ID == yubiKey573ID && slot.Algorithm == piv.AlgX25519 && !slot.Imported && slot.PrivateKeyPKCS8 == nil
}
