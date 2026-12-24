package sim

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func fusionTag(selector []byte) uint {
	return uint(selector[0])<<16 | uint(selector[1])<<8 | uint(selector[2])
}

func fusionDiscovery(p profile.Profile) []byte {
	app, _ := p.Applet(profile.PIV)
	data := append(iso7816.EncodeTLV(0x4f, app.AID), iso7816.EncodeTLV(0x5f2f, []byte{0x58, 0x00})...)
	return iso7816.EncodeTLV(0x7e, data)
}

// fusionAbsentResetClearStatus reports the status of an authenticated empty
// clear for a Fusion object without writable storage.
func fusionAbsentResetClearStatus(selector []byte) uint16 {
	switch len(selector) {
	case 2:
		switch uint(binary.BigEndian.Uint16(selector)) {
		case piv.ObjectPIVAuthKey, piv.ObjectDigitalSigKey, piv.ObjectKeyMgmtKey, piv.ObjectCardAuthKey,
			piv.ObjectFingerprint1, piv.ObjectFingerprint2, piv.ObjectPrintedInfo, piv.ObjectFacialImage,
			piv.ObjectSecurityObject:
			return iso7816.SwFileNotFound
		}
	case 3:
		if fusionTag(selector) == piv.ObjectCCC {
			return swOK
		}
	}
	return 0
}

func fusionWriteGeneration(p profile.Profile, state *profile.State, session *cardSession, selector, value []byte) modelResponse {
	response := modelResponse{SW: swSecurityStatus, Selector: fmt.Sprintf("%X", selector)}
	pending := session.fusionImport
	session.fusionImport = nil
	if !session.mgm {
		return response
	}
	tag := fusionTag(selector)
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
		response.SW = swWrongData
		if p.FusionSupportsImport(tag) {
			return fusionWriteImportComponent(state, session, pending, tag, value, response)
		}
		return response
	}
	if after.FusionGenerationState != before.FusionGenerationState || before.Incomplete != after.Incomplete {
		if after.PrivatePresent || after.PublicPresent {
			setFusionGenerationObject(state, tag, after)
		} else {
			state.FusionGeneration = maps.Clone(state.FusionGeneration)
			delete(state.FusionGeneration, tag)
		}
	}
	response.SW = swOK
	return response
}

func fusionObjectMetadata(p profile.Profile, state *profile.State, selector []byte) []byte {
	if len(selector) != 3 || selector[0] != 0xff {
		return nil
	}
	if selector[1] == 0xf3 {
		for _, mirror := range profile.FusionMirrors() {
			if mirror.Selector == selector[2] {
				return fusionMirrorMetadata(p, state, selector, mirror)
			}
		}
		return nil
	}
	tag := fusionTag(selector)
	if !slices.Contains(profile.FusionGenerationTags(), tag) {
		return nil
	}
	return fusionGenerationMetadata(tag, state.FusionGeneration[tag])
}

// The opaque access descriptors use synthetic TLVs with the captured lengths.
func fusionAccessDescriptor(accessSize, templateSize int) []byte {
	access := iso7816.EncodeTLV(0x8c, make([]byte, accessSize))
	template := iso7816.EncodeTLV(0xe1, make([]byte, templateSize-2))
	return iso7816.EncodeTLV(0xa0, append(access, iso7816.EncodeTLV(0xa1, template)...))
}

func fusionMirrorMetadata(p profile.Profile, state *profile.State, selector []byte, mirror profile.FusionMirror) []byte {
	templateSize := 2
	if mirror.Selector >= 0x40 {
		templateSize = 3
	}
	data := fusionAccessDescriptor(3, templateSize)
	file := binary.BigEndian.AppendUint16(nil, mirror.File)
	data = append(data, iso7816.EncodeTLV(0x83, file)...)
	data = append(data, iso7816.EncodeTLV(0x84, iso7816.EncodeTag(mirror.Object))...)
	var size int
	status := byte(0x03)
	binding, ok := p.Binding(appletAddress(p, profile.PIV, profile.PIVData, selector))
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

func fusionGenerationMetadata(tag uint, object profile.FusionGenerationObject) []byte {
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
		if algorithm == 0 {
			algorithm = 0x11 // Synthetic P-256 object markers.
		}
	}
	if object.PublicPresent {
		public = 0x55
		if object.Imported {
			public = 0xaa
		}
	}
	data := fusionAccessDescriptor(accessSize, templateSize)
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
