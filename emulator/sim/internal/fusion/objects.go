package fusion

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func selectorTag(selector []byte) uint {
	return uint(selector[0])<<16 | uint(selector[1])<<8 | uint(selector[2])
}

func discovery(p profile.Profile) []byte {
	app, _ := p.Applet(profile.PIV)
	data := append(iso7816.EncodeTLV(0x4f, app.AID), iso7816.EncodeTLV(0x5f2f, []byte{0x58, 0x00})...)
	return iso7816.EncodeTLV(0x7e, data)
}

// absentResetClearStatus reports the status of an authenticated empty
// clear for a Fusion object without writable storage.
func absentResetClearStatus(selector []byte) uint16 {
	switch len(selector) {
	case 2:
		switch uint(binary.BigEndian.Uint16(selector)) {
		case piv.ObjectPIVAuthKey, piv.ObjectDigitalSigKey, piv.ObjectKeyMgmtKey, piv.ObjectCardAuthKey,
			piv.ObjectFingerprint1, piv.ObjectFingerprint2, piv.ObjectPrintedInfo, piv.ObjectFacialImage,
			piv.ObjectSecurityObject:
			return iso7816.SwFileNotFound
		}
	case 3:
		if selectorTag(selector) == piv.ObjectCCC {
			return driver.SWOK
		}
	}
	return 0
}

func (p modelDefinition) readPublicData(x *driver.Exchange, fallback func(*driver.Exchange) (driver.Reply, error)) (driver.Reply, error) {
	cmd := x.Command
	selector, rest, ok := driver.ParseSelector(cmd.Data, 0x5c)
	if !ok || len(rest) != 0 {
		return driver.Status(driver.SWWrongData), nil
	}
	if p.lifecycle && bytes.Equal(selector, []byte{0x7e}) {
		return driver.Reply{Data: discovery(p.Profile), SW: driver.SWOK, Selector: "7E"}, nil
	}
	address := driver.AppletAddress(p.Profile, profile.PIV, profile.PIVData, selector)
	if binding, ok := p.Binding(address); ok && binding.Kind == profile.Computed && binding.Property == "serial" {
		data := iso7816.EncodeTLV(0x53, p.serialData(x.Serial))
		return driver.Reply{Data: data, SW: driver.SWOK, Selector: binding.Address.Selector}, nil
	}
	reply, err := fallback(x)
	if errors.Is(err, driver.ErrUnmodeled) && p.lifecycle && len(selector) == 2 {
		// These two-byte selectors report 6A82 on clear and readback.
		if sw := absentResetClearStatus(selector); sw != 0 {
			return driver.Reply{SW: sw, Selector: address.Selector}, nil
		}
	}
	return reply, err
}

func (p modelDefinition) writePublicData(x *driver.Exchange) (driver.Reply, error) {
	state, session, cmd := x.State, x.Session, x.Command
	selector, value, ok := driver.ParseSelector(cmd.Data, 0x5c)
	if !ok {
		return driver.Status(driver.SWWrongData), nil
	}
	if p.lifecycle {
		if len(selector) == 3 {
			tag := selectorTag(selector)
			switch {
			case tag == 0xff840b:
				return setManagementKey(&state.MGM, session, x.Challenge, cmd, value, x.Joined), nil
			case resettableGenerationTag(tag):
				return p.writeGeneration(state, session, selector, value), nil
			case p.keyOperations && len(value) > 1 && value[0] == 0x7f &&
				(value[1] == privateComponent || value[1] == publicComponent) &&
				slices.Contains(generationTags(), tag):
				return driver.Status(driver.SWWrongData), nil
			}
		}
		if bytes.Equal(value, []byte{0x53, 0x00}) {
			address := driver.AppletAddress(p.Profile, profile.PIV, profile.PIVData, selector)
			if _, bound := p.Binding(address); !bound {
				if sw := absentResetClearStatus(selector); sw != 0 {
					if !session.MGM {
						sw = driver.SWSecurityStatus
					}
					return driver.Reply{SW: sw, Selector: address.Selector}, nil
				}
			}
		}
	}
	return driver.WritePublicData(p.Profile, state, session, cmd)
}

func (p modelDefinition) writeGeneration(state *profile.State, session *driver.Session, selector, value []byte) driver.Reply {
	response := driver.Reply{SW: driver.SWSecurityStatus, Selector: fmt.Sprintf("%X", selector)}
	vendor := vendorState(session)
	pending := vendor.pendingImport
	vendor.pendingImport = nil
	defer func() { vendor.save(session) }()
	if !session.MGM {
		return response
	}
	tag := selectorTag(selector)
	before := state.FusionGeneration[tag]
	after := before
	switch {
	case bytes.Equal(value, []byte{0x7f, 0x48, 0}):
		after.PrivatePresent = false
		after.PrivateKeyPKCS8 = nil
	case bytes.Equal(value, []byte{0x7f, 0x49, 0}):
		after.PublicPresent = false
		after.Incomplete = false
	default:
		response.SW = driver.SWWrongData
		if p.supportsImport(tag) {
			return writeImportComponent(state, &vendor, pending, tag, value, response)
		}
		return response
	}
	if after.FusionGenerationState != before.FusionGenerationState || before.Incomplete != after.Incomplete {
		if after.PrivatePresent || after.PublicPresent {
			setGenerationObject(state, tag, after)
		} else {
			state.FusionGeneration = maps.Clone(state.FusionGeneration)
			delete(state.FusionGeneration, tag)
		}
	}
	response.SW = driver.SWOK
	return response
}

func objectMetadata(p profile.Profile, state *profile.State, selector []byte) []byte {
	if len(selector) != 3 || selector[0] != 0xff {
		return nil
	}
	if selector[1] == 0xf3 {
		for _, mirror := range publicMirrors() {
			if mirror.Selector == selector[2] {
				return mirrorMetadata(p, state, selector, mirror)
			}
		}
		return nil
	}
	tag := selectorTag(selector)
	if !slices.Contains(generationTags(), tag) {
		return nil
	}
	return generationMetadata(tag, state.FusionGeneration[tag])
}

// The opaque access descriptors use synthetic TLVs with the captured lengths.
func accessDescriptor(accessSize, templateSize int) []byte {
	access := iso7816.EncodeTLV(0x8c, make([]byte, accessSize))
	template := iso7816.EncodeTLV(0xe1, make([]byte, templateSize-2))
	return iso7816.EncodeTLV(0xa0, append(access, iso7816.EncodeTLV(0xa1, template)...))
}

func mirrorMetadata(p profile.Profile, state *profile.State, selector []byte, mirror publicMirror) []byte {
	templateSize := 2
	if mirror.Selector >= 0x40 {
		templateSize = 3
	}
	data := accessDescriptor(3, templateSize)
	file := binary.BigEndian.AppendUint16(nil, mirror.File)
	data = append(data, iso7816.EncodeTLV(0x83, file)...)
	data = append(data, iso7816.EncodeTLV(0x84, iso7816.EncodeTag(mirror.Object))...)
	var size int
	status := byte(0x03)
	binding, ok := p.Binding(driver.AppletAddress(p, profile.PIV, profile.PIVData, selector))
	if ok && binding.Property == "serial" {
		status, size = 0x05, 8
	} else if cell := state.Cells[binding.Cell]; ok && cell.Present {
		status, size = 0x05, len(cell.Data)
		if object, _, err := iso7816.ParseTLV(cell.Data); err == nil && object.Tag == 0x53 {
			size = len(object.Value)
		}
	}
	data = append(data, 0x8a, 1, status, 0x80, 2, 0x7f, 0xfb)
	data = append(data, iso7816.EncodeTLV(0x81, binary.BigEndian.AppendUint16(nil, uint16(size)))...)
	return iso7816.EncodeTLV(0xe2, data)
}

func generationMetadata(tag uint, object profile.FusionGenerationObject) []byte {
	accessSize, templateSize := 6, 4
	reference := byte(tag)
	credential := tag == 0xff840e
	switch tag {
	case 0xff9004:
		templateSize++
	case 0xff900a, 0xff900c, 0xff900d, 0xff900e:
		reference = byte(tag) + 0x90
	case 0xff840e:
		accessSize, templateSize, reference = 5, 3, 0x9e
	default:
		accessSize, reference = 5, byte(tag)+0x72
	}
	status, algorithm, public := byte(0x03), byte(0xff), byte(0)
	if object.Incomplete {
		status, algorithm = 0x04, object.Algorithm
	} else if object.PrivatePresent || object.PublicPresent {
		status, algorithm = 0x05, object.Algorithm
	}
	if object.PublicPresent {
		public = 0x55
		if object.Imported {
			public = 0xaa
		}
	}
	data := accessDescriptor(accessSize, templateSize)
	data = append(data, 0x83, 1, reference, 0x8a, 1, status)
	data = iso7816.EncodeTLV(0xe2, data)
	if credential {
		data = append(data, 0x9a, 1, 0xff, 0x9b, 1, 0xff)
	}
	data = append(data, 0x99, 2, 0xff, 0xff, 0x9c, 2, 0xff, 0xff, 0x80, 1, algorithm)
	if !credential {
		data = append(data, 0x9d, 1, public)
	}
	return data
}
