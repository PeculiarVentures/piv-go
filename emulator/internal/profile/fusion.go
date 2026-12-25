package profile

import (
	"fmt"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// FusionGenerationTags returns the observed DF35 discovery list in applet order.
func FusionGenerationTags() []uint {
	return []uint{
		0xff9023, 0xff9022, 0xff9021, 0xff9020, 0xff901f, 0xff901e, 0xff901d,
		0xff901c, 0xff901b, 0xff901a, 0xff9019, 0xff9018, 0xff9017, 0xff9016,
		0xff9015, 0xff9014, 0xff9013, 0xff9012, 0xff9011, 0xff9010, 0xff9004,
		0xff840e, 0xff900e, 0xff900d, 0xff900c, 0xff840b, 0xff900a,
	}
}

// FusionResettableGenerationTag reports an object with a captured clear.
func FusionResettableGenerationTag(tag uint) bool {
	switch tag {
	case 0xff900a, 0xff900c, 0xff900d, 0xff900e:
		return true
	}
	return tag >= 0xff9010 && tag <= 0xff9023
}

func FusionGenerationTag(slot byte) uint {
	switch piv.Slot(slot) {
	case piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth:
		return 0xff9000 | uint(slot-0x90)
	default:
		return 0
	}
}

// FusionKeyTag maps primary and retired slots to their SafeNet key objects.
func FusionKeyTag(slot byte) uint {
	if piv.IsRetiredSlot(piv.Slot(slot)) {
		return 0xff9010 + uint(slot-0x82)
	}
	return FusionGenerationTag(slot)
}

// FusionSupportsImport checks that the embedded profile has the key and mirror
// binding for the target. Older snapshots may alias a retired mirror to a
// different slot's public object.
func (p Profile) FusionSupportsImport(tag uint) bool {
	if !p.FusionCrypto || !FusionResettableGenerationTag(tag) {
		return false
	}
	if tag < 0xff9010 {
		return true
	}
	object, err := piv.ObjectIDForSlot(piv.Slot(tag - 0xff9010 + 0x82))
	if err != nil {
		return false
	}
	aid := hexBytes(pivAID)
	standard, ok := p.Binding(Address{aid, PIVData, fmt.Sprintf("%06X", object)})
	if !ok || standard.Cell == "" {
		return false
	}
	for _, mirror := range FusionMirrors() {
		if mirror.Object == object {
			alias, ok := p.Binding(Address{aid, PIVData, fmt.Sprintf("FFF3%02X", mirror.Selector)})
			return ok && standard.Cell == alias.Cell && standard.WriteMGM && alias.WriteMGM
		}
	}
	return false
}

// FusionCryptoAlgorithm identifies the key algorithms used by GENERATE and stored keys.
func FusionCryptoAlgorithm(algorithm byte) cardcrypto.Algorithm {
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

// FusionImportAlgorithm identifies the vendor algorithms modeled for import.
func FusionImportAlgorithm(algorithm byte) cardcrypto.Algorithm {
	switch algorithm {
	case piv.AlgRSA3072:
		return cardcrypto.RSA3072
	case piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384:
		return FusionCryptoAlgorithm(algorithm)
	default:
		return ""
	}
}

// RestorePrivateKey decodes the key using the snapshot rules for its origin.
func (object FusionGenerationObject) RestorePrivateKey() (cardcrypto.Key, error) {
	if object.Imported {
		return cardcrypto.ParseImportedPKCS8(FusionImportAlgorithm(object.Algorithm), object.PrivateKeyPKCS8)
	}
	return cardcrypto.ParsePKCS8(FusionCryptoAlgorithm(object.Algorithm), object.PrivateKeyPKCS8)
}

func (p *Profile) addFusionPublicAbsences() {
	aid := hexBytes(pivAID)
	source := hardware(fusionDoc)
	add := func(tag string, status uint16) {
		if _, bound := p.Binding(Address{aid, PIVData, tag}); !bound {
			p.Absence = append(p.Absence, AbsenceRule{aid, PIVData, tag, 3, status, source})
		}
	}
	for _, mirror := range FusionMirrors() {
		selector := mirror.Selector
		add(fmt.Sprintf("FFF3%02X", selector), 0x6a80)
		// The corresponding 5FC1 selectors were also probed individually.
		status := uint16(0x6a80)
		if selector == 0x04 || selector == 0x27 || selector >= 0x40 {
			status = 0x6a82
		}
		add(fmt.Sprintf("5FC1%02X", selector), status)
	}
}

func fusionLabel() []byte {
	const label = "eToken Fusion NFC PIV"
	// The label descriptor and outer object retain the observed shape.
	value := make([]byte, 62)
	copy(value, []byte{0x80, 0x00, 0x11, 0x01, byte(len(label))})
	copy(value[5:], label)
	return iso7816.EncodeTLV(0x53, value)
}
