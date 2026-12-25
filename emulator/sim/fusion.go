package sim

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func dispatchFusion(p profile.Profile, state *profile.State, session *cardSession, challenge *[]byte, serial uint32, cmd apdu.Command, joined bool) (modelResponse, error) {
	switch {
	case p.FusionQualifiedReads && cmd.Proprietary && cmd.Channel == 1 && cmd.INS == 0xcb && cmd.P1 == 0xdf && len(cmd.Data) == 0:
		return fusionAdminInfo(p, session, cmd.P2)
	case cmd.Proprietary && cmd.Channel == 1 && cmd.INS == 0xcb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
		return fusionMetadata(p, state, session, cmd)
	case cmd.Proprietary && session.selected[cmd.Channel] == profile.Vendor &&
		cmd.INS == 0xca && cmd.P1 == 0x01 && cmd.P2 == 0x04 && len(cmd.Data) == 0:
		data := fusionSerial(p, serial)
		return modelResponse{Data: append([]byte{0x01, 0x04, byte(len(data))}, data...), SW: swOK}, nil
	case cmd.Proprietary || session.selected[cmd.Channel] != profile.PIV:
		return modelResponse{}, ErrUnmodeled
	}

	switch {
	case p.FusionQualifiedReads && cmd.INS == 0x20 && cmd.P1 == 0x00 && cmd.P2 == 0x81 && fusionEmptyVerify(cmd):
		return responseStatus(iso7816.SwReferencedDataNotFound), nil
	case cmd.INS == 0x87 && cmd.P1 == 0x08 && cmd.P2 == 0x9b:
		return fusionAuthenticate(p, &state.MGM, session, challenge, cmd)
	case p.FusionCrypto && cmd.INS == 0x47:
		return fusionGenerateKey(p, state, session, cmd)
	case p.FusionCrypto && cmd.INS == 0x87 && cmd.P2 != byte(piv.SlotManagement):
		return fusionSign(state, session, cmd)
	case cmd.INS == 0xdb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
		if p.FusionLifecycle {
			selector, value, ok := parseSelector(cmd.Data, 0x5c)
			if ok && len(selector) == 3 {
				tag := fusionTag(selector)
				if tag == 0xff840b {
					return fusionSetManagementKey(&state.MGM, session, challenge, cmd, value, joined), nil
				}
				if profile.FusionResettableGenerationTag(tag) {
					return fusionWriteGeneration(p, state, session, selector, value), nil
				}
				if p.FusionCrypto && len(value) > 1 && value[0] == 0x7f &&
					(value[1] == fusionPrivateComponent || value[1] == fusionPublicComponent) &&
					slices.Contains(profile.FusionGenerationTags(), tag) {
					return responseStatus(swWrongData), nil
				}
			}
		}
		return writePublicData(p, state, session, cmd)
	default:
		return modelResponse{}, ErrUnmodeled
	}
}

func fusionSerial(p profile.Profile, serial uint32) []byte {
	if p.FusionQualifiedReads {
		return fmt.Appendf(nil, "%08X", serial)
	}
	return fmt.Appendf(nil, "SIM%010d", serial)
}

// The empty vendor SELECT returned this FCI shape. Its opaque values are synthetic.
var fusionVendorFCI = func() []byte {
	proprietary := iso7816.EncodeTLV(0x73, make([]byte, 76))
	proprietary = append(proprietary, iso7816.EncodeTLV(0x9f6e, make([]byte, 6))...)
	proprietary = append(proprietary, iso7816.EncodeTLV(0x9f65, []byte{0})...)
	name := iso7816.EncodeTLV(0x84, make([]byte, 8))
	return iso7816.EncodeTLV(0x6f, append(name, iso7816.EncodeTLV(0xa5, proprietary)...))
}()

func fusionAdminInfo(p profile.Profile, session *cardSession, selector byte) (modelResponse, error) {
	var data []byte
	switch selector {
	case 0x30:
		data = iso7816.EncodeTLV(0xdf30, []byte("v4.00"))
	case 0x34:
		mirrors := profile.FusionMirrors()
		data = make([]byte, 0, len(mirrors)*3)
		for _, mirror := range mirrors {
			data = append(data, 0xff, 0xf3, mirror.Selector)
		}
	case 0x35:
		tags := profile.FusionGenerationTags()
		data = make([]byte, 0, len(tags)*3)
		for _, tag := range tags {
			data = append(data, iso7816.EncodeTag(tag)...)
		}
	case 0x39:
		// DF39 has a four-byte response that can vary between captures.
		data = []byte{0x00, 0x01, 0xac, 0xb8}
	default:
		return modelResponse{}, ErrUnmodeled
	}
	response := modelResponse{Data: data, SW: swOK, Selector: fmt.Sprintf("DF%02X", selector)}
	if session.selected[1] != profile.Admin {
		response.Data, response.SW = nil, p.UnselectedAdminSW
	}
	return response, nil
}

func fusionEmptyVerify(cmd apdu.Command) bool {
	// A short Le of 00 is parsed as 256. Preserve the normal length checks
	// for credential presentations and for other encodings.
	return len(cmd.Data) == 0 && (!cmd.HasLe || (!cmd.Extended && cmd.Le == 256))
}

func fusionMetadata(p profile.Profile, state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	selector, rest, ok := parseSelector(cmd.Data, 0x4d)
	if !ok || len(rest) != 0 {
		return responseStatus(swWrongData), nil
	}
	address := appletAddress(p, profile.Admin, profile.SafeNetMetadata, selector)
	binding, ok := p.Binding(address)
	if !ok {
		if p.FusionLifecycle {
			if address.Selector == "FFF323" {
				if session.selected[cmd.Channel] != profile.Admin {
					return responseStatus(p.UnselectedAdminSW), nil
				}
				return responseStatus(iso7816.SwFileNotFound), nil
			}
			if data := fusionObjectMetadata(p, state, selector); data != nil {
				if session.selected[cmd.Channel] != profile.Admin {
					return responseStatus(p.UnselectedAdminSW), nil
				}
				return modelResponse{Data: data, SW: swOK, Selector: address.Selector}, nil
			}
		}
		return modelResponse{}, ErrUnmodeled
	}
	if session.selected[cmd.Channel] != profile.Admin {
		return modelResponse{SW: p.UnselectedAdminSW, Selector: binding.Address.Selector}, nil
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
		return modelResponse{}, fmt.Errorf("invalid Fusion credential metadata binding")
	}
	data := []byte{0x9a, 0x01, byte(retry.Max), 0x9b, 0x01, byte(retry.Left)}
	if p.FusionQualifiedReads {
		data = fusionRetryMetadata(binding.Property, data)
	}
	return modelResponse{Data: data, SW: swOK, Selector: binding.Address.Selector}, nil
}

func fusionRetryMetadata(property string, counters []byte) []byte {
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

func fusionAuthStep(data []byte) byte {
	step, _ := fusionAuthValue(data)
	return step
}

func fusionAuthValue(data []byte) (byte, []byte) {
	inner, ok := profile.FixedTLV(data, 0x7c)
	if !ok || len(inner) == 0 {
		return 0, nil
	}
	step := inner[0]
	if step != 0x81 && step != 0x82 {
		return 0, nil
	}
	value, ok := profile.FixedTLV(inner, step)
	if !ok {
		return 0, nil
	}
	return step, value
}

func fusionAuthenticate(p profile.Profile, retry *profile.Retry, session *cardSession, challenge *[]byte, cmd apdu.Command) (modelResponse, error) {
	step, value := fusionAuthValue(cmd.Data)
	if step == 0x81 && len(value) == 0 {
		*challenge = nil
		if retry.Blocked {
			return responseStatus(p.MGM.BlockedSW), nil
		}
		*challenge = make([]byte, aes.BlockSize)
		if _, err := rand.Read(*challenge); err != nil {
			return modelResponse{}, fmt.Errorf("generate emulator challenge: %w", err)
		}
		challengeResponse := iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x81, *challenge))
		return modelResponse{Data: challengeResponse, SW: swOK}, nil
	}

	pending := *challenge
	*challenge = nil
	session.mgm = false
	session.fusionTransaction.mgmAuthenticated = false
	if step != 0x82 || len(value) != aes.BlockSize {
		return responseStatus(swWrongData), nil
	}
	if retry.Blocked {
		return responseStatus(p.MGM.BlockedSW), nil
	}
	if len(pending) != aes.BlockSize {
		return responseStatus(swConditions), nil
	}
	block, err := aes.NewCipher(retry.Value)
	if err != nil {
		return modelResponse{}, err
	}
	var want [aes.BlockSize]byte
	block.Encrypt(want[:], pending)
	if subtle.ConstantTimeCompare(value, want[:]) != 1 {
		useAttempt(retry)
		return responseStatus(p.ManagementRejectedSW), nil
	}
	retry.Left = retry.Max
	session.mgm = true
	session.fusionTransaction.mgmAuthenticated = session.fusionTransaction.active
	return responseStatus(swOK), nil
}

func fusionSetManagementKey(retry *profile.Retry, session *cardSession, challenge *[]byte, cmd apdu.Command, value []byte, joined bool) modelResponse {
	resp := modelResponse{SW: swSecurityStatus, Selector: "FF840B"}
	if !session.mgm {
		return resp
	}
	resp.SW = swWrongData
	if cmd.CLA != 0 || cmd.Extended || joined || (cmd.HasLe && cmd.Le != 256) {
		return resp
	}
	// The credential contains one 7F4A object with an AES-128 algorithm
	// identifier and exactly one key field.
	if len(value) < 2 || value[0] != 0x7f {
		return resp
	}
	inner, ok := profile.FixedTLV(value[1:], 0x4a)
	algorithm := []byte{0x80, 0x01, piv.AlgAES128}
	if !ok || !bytes.HasPrefix(inner, algorithm) {
		return resp
	}
	key, ok := profile.FixedTLV(inner[len(algorithm):], 0x90)
	if !ok || len(key) != profile.ManagementKeySize(piv.AlgAES128) {
		return resp
	}
	retry.Value = bytes.Clone(key)
	session.mgm = false
	session.fusionTransaction.mgmAuthenticated = false
	*challenge = nil
	resp.SW = swOK
	return resp
}
