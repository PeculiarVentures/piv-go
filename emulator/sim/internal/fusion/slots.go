package fusion

import (
	"fmt"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/piv"
)

// generationTags returns the observed DF35 discovery list in applet order.
func generationTags() []uint {
	return []uint{
		0xff9023, 0xff9022, 0xff9021, 0xff9020, 0xff901f, 0xff901e, 0xff901d,
		0xff901c, 0xff901b, 0xff901a, 0xff9019, 0xff9018, 0xff9017, 0xff9016,
		0xff9015, 0xff9014, 0xff9013, 0xff9012, 0xff9011, 0xff9010, 0xff9004,
		0xff840e, 0xff900e, 0xff900d, 0xff900c, 0xff840b, 0xff900a,
	}
}

// resettableGenerationTag reports an object with a captured clear.
func resettableGenerationTag(tag uint) bool {
	switch tag {
	case 0xff900a, 0xff900c, 0xff900d, 0xff900e:
		return true
	}
	return tag >= 0xff9010 && tag <= 0xff9023
}

func generationTag(slot byte) uint {
	switch piv.Slot(slot) {
	case piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth:
		return 0xff9000 | uint(slot-0x90)
	default:
		return 0
	}
}

// keyTag maps primary and retired slots to their SafeNet key objects.
func keyTag(slot byte) uint {
	if piv.IsRetiredSlot(piv.Slot(slot)) {
		return 0xff9010 + uint(slot-0x82)
	}
	return generationTag(slot)
}

// supportsImport reports whether a target supports component import.
// A retired slot's public object and mirror must allow management writes to
// the same cell.
func (p modelDefinition) supportsImport(tag uint) bool {
	if !p.keyOperations || !resettableGenerationTag(tag) {
		return false
	}
	if tag < 0xff9010 {
		return true
	}
	object, err := piv.ObjectIDForSlot(piv.Slot(tag - 0xff9010 + 0x82))
	if err != nil {
		return false
	}
	aid := profile.PIVAIDHex
	standard, ok := p.Binding(profile.Address{AID: aid, Namespace: profile.PIVData, Selector: fmt.Sprintf("%06X", object)})
	if !ok || standard.Cell == "" {
		return false
	}
	for _, mirror := range publicMirrors() {
		if mirror.Object == object {
			alias, ok := p.Binding(profile.Address{AID: aid, Namespace: profile.PIVData, Selector: fmt.Sprintf("FFF3%02X", mirror.Selector)})
			return ok && standard.Cell == alias.Cell && standard.WriteMGM && alias.WriteMGM
		}
	}
	return false
}

// generationAlgorithm identifies the key algorithms used by GENERATE and stored keys.
func generationAlgorithm(algorithm byte) cardcrypto.Algorithm {
	switch algorithm {
	case piv.AlgRSA1024:
		return cardcrypto.RSA1024
	case piv.AlgRSA2048:
		return cardcrypto.RSA2048
	case piv.AlgECCP256:
		return cardcrypto.ECDSAP256
	case piv.AlgECCP384:
		return cardcrypto.ECDSAP384
	default:
		return ""
	}
}

// importAlgorithm identifies the vendor algorithms modeled for import.
func importAlgorithm(algorithm byte) cardcrypto.Algorithm {
	switch algorithm {
	case piv.AlgRSA3072:
		return cardcrypto.RSA3072
	case piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384:
		return generationAlgorithm(algorithm)
	default:
		return ""
	}
}

// restorePrivateKey decodes the key using the snapshot rules for its origin.
func restorePrivateKey(object profile.FusionGenerationObject) (cardcrypto.Key, error) {
	if object.Imported {
		return cardcrypto.ParseImportedPKCS8(importAlgorithm(object.Algorithm), object.PrivateKeyPKCS8)
	}
	return cardcrypto.ParsePKCS8(generationAlgorithm(object.Algorithm), object.PrivateKeyPKCS8)
}
