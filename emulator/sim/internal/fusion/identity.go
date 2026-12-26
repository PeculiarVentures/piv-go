package fusion

import (
	"fmt"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func (p modelDefinition) serialData(serial uint32) []byte {
	if p.qualifiedReads {
		return fmt.Appendf(nil, "%08X", serial)
	}
	return fmt.Appendf(nil, "SIM%010d", serial)
}

func (p modelDefinition) readVendorSerial(x *driver.Exchange) (driver.Reply, error) {
	data := p.serialData(x.Serial)
	return driver.Reply{Data: append([]byte{0x01, 0x04, byte(len(data))}, data...), SW: driver.SWOK}, nil
}

// The empty vendor SELECT returned this FCI shape. Its opaque values are synthetic.
var vendorFCI = func() []byte {
	proprietary := iso7816.EncodeTLV(0x73, make([]byte, 76))
	proprietary = append(proprietary, iso7816.EncodeTLV(0x9f6e, make([]byte, 6))...)
	proprietary = append(proprietary, iso7816.EncodeTLV(0x9f65, []byte{0})...)
	name := iso7816.EncodeTLV(0x84, make([]byte, 8))
	return iso7816.EncodeTLV(0x6f, append(name, iso7816.EncodeTLV(0xa5, proprietary)...))
}()

func (p modelDefinition) adminInfo(x *driver.Exchange) (driver.Reply, error) {
	session, selector := x.Session, x.Command.P2
	var data []byte
	switch selector {
	case 0x30:
		data = iso7816.EncodeTLV(0xdf30, []byte("v4.00"))
	case 0x34:
		mirrors := publicMirrors()
		data = make([]byte, 0, len(mirrors)*3)
		for _, mirror := range mirrors {
			data = append(data, 0xff, 0xf3, mirror.Selector)
		}
	case 0x35:
		tags := generationTags()
		data = make([]byte, 0, len(tags)*3)
		for _, tag := range tags {
			data = append(data, iso7816.EncodeTag(tag)...)
		}
	case 0x39:
		// DF39 has a four-byte response that can vary between captures.
		data = []byte{0x00, 0x01, 0xac, 0xb8}
	default:
		return driver.Reply{}, driver.ErrUnmodeled
	}
	response := driver.Reply{Data: data, SW: driver.SWOK, Selector: fmt.Sprintf("DF%02X", selector)}
	if session.Selected[1] != adminApplet {
		response.Data, response.SW = nil, p.unselectedAdminSW
	}
	return response, nil
}

func (p modelDefinition) metadata(x *driver.Exchange) (driver.Reply, error) {
	state, session, cmd := x.State, x.Session, x.Command
	selector, rest, ok := driver.ParseSelector(cmd.Data, 0x4d)
	if !ok || len(rest) != 0 {
		return driver.Status(driver.SWWrongData), nil
	}
	address := driver.AppletAddress(p.Profile, adminApplet, metadataNamespace, selector)
	binding, ok := p.Binding(address)
	if !ok {
		if p.lifecycle {
			if address.Selector == "FFF323" {
				if session.Selected[cmd.Channel] != adminApplet {
					return driver.Status(p.unselectedAdminSW), nil
				}
				return driver.Status(iso7816.SwFileNotFound), nil
			}
			if data := objectMetadata(p.Profile, state, selector); data != nil {
				if session.Selected[cmd.Channel] != adminApplet {
					return driver.Status(p.unselectedAdminSW), nil
				}
				return driver.Reply{Data: data, SW: driver.SWOK, Selector: address.Selector}, nil
			}
		}
		return driver.Reply{}, driver.ErrUnmodeled
	}
	if session.Selected[cmd.Channel] != adminApplet {
		return driver.Reply{SW: p.unselectedAdminSW, Selector: binding.Address.Selector}, nil
	}
	var retry profile.Retry
	switch binding.Property {
	case "pin":
		retry = state.PIN
	case "puk":
		retry = state.PUK
	case "mgm":
		retry = state.MGM
	default:
		return driver.Reply{}, fmt.Errorf("invalid Fusion credential metadata binding")
	}
	data := []byte{0x9a, 0x01, byte(retry.Max), 0x9b, 0x01, byte(retry.Left)}
	if p.qualifiedReads {
		data = retryMetadata(binding.Property, data)
	}
	return driver.Reply{Data: data, SW: driver.SWOK, Selector: binding.Address.Selector}, nil
}

func retryMetadata(property string, counters []byte) []byte {
	if property == "mgm" {
		descriptor := []byte{
			0xa0, 0x0d, 0x8c, 0x05, 0, 0, 0, 0, 0, 0xa1, 0x04, 0xe0, 0, 0, 0,
			0x83, 0x01, 0x9b, 0x8a, 0x01, 0x05,
		}
		data := append(iso7816.EncodeTLV(0xe2, descriptor), counters...)
		return append(data, 0x99, 0x02, 0xff, 0xff, 0x9c, 0x02, 0xff, 0xff, 0x80, 0x01, 0x08)
	}
	descriptor := []byte{0xa0, 0x0b, 0x8c, 0x04, 0xf0, 0, 0, 0, 0xa1, 0x03, 0xe0, 0x07, 0x07, 0x83, 0x01, 0x80}
	reference := byte(0x81)
	if property == "puk" {
		descriptor = []byte{0xa0, 0x0a, 0x8c, 0x03, 0xd0, 0, 0xff, 0xa1, 0x03, 0xe0, 0xff, 0xff, 0x83, 0x01, 0x81}
		reference = 0xff
	}
	data := append(iso7816.EncodeTLV(0xe2, descriptor), counters...)
	data = append(data, 0x99, 0x01, 0xff, 0x9c, 0x01, 0xff, 0x9d, 0x01, reference, 0x9e, 0x01, 0xa5)
	// Preserve the opaque field's length using synthetic bytes.
	return append(data, iso7816.EncodeTLV(0x91, make([]byte, 20))...)
}
