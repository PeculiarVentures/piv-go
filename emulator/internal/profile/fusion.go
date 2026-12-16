package profile

import (
	"fmt"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

// FusionMirrorSelectors returns the suffixes of the advertised FFF3xx objects
// in the order of the DF34 reply.
func FusionMirrorSelectors() []byte {
	return []byte{
		0x44, 0x43, 0x42, 0x41, 0x40,
		0x73, 0x72, 0x71, 0x70, 0x6f, 0x6e, 0x6d, 0x6c, 0x6b, 0x6a,
		0x69, 0x68, 0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61, 0x60,
		0x9e, 0x9d, 0x9c, 0x9a,
		0x57, 0x56, 0x55, 0x54, 0x53, 0x52, 0x51,
		0x04, 0x22, 0x0d, 0x21, 0x20, 0x1f, 0x1e, 0x1d, 0x1c, 0x1b,
		0x1a, 0x19, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0x10,
		0x27, 0x0e, 0x06, 0x01, 0x0b, 0x0a, 0x0f, 0x08, 0x09, 0x03,
		0x05, 0x02, 0x07,
	}
}

func (p *Profile) addFusionPublicAbsences() {
	aid := hexBytes(pivAID)
	source := hardware(fusionDoc)
	add := func(tag string, status uint16) {
		if _, bound := p.Binding(Address{aid, PIVData, tag}); !bound {
			p.Absence = append(p.Absence, AbsenceRule{aid, PIVData, tag, 3, status, source})
		}
	}
	for _, selector := range FusionMirrorSelectors() {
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
