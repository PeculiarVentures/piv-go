package sim

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"maps"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func dispatchFusion(p profile.Profile, state *profile.State, session *cardSession, challenge *[]byte, serial uint32, cmd apdu.Command) (modelResponse, error) {
	switch {
	case cmd.Proprietary && cmd.Channel == 1 && cmd.INS == 0xcb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
		return fusionMetadata(p, state, session, cmd)
	case cmd.Proprietary && session.selected[cmd.Channel] == profile.Vendor &&
		cmd.INS == 0xca && cmd.P1 == 0x01 && cmd.P2 == 0x04 && len(cmd.Data) == 0:
		data := []byte(fmt.Sprintf("SIM%010d", serial))
		return modelResponse{Data: append([]byte{0x01, 0x04, byte(len(data))}, data...), SW: swOK}, nil
	case cmd.Proprietary || session.selected[cmd.Channel] != profile.PIV:
		return modelResponse{}, ErrUnmodeled
	}

	switch {
	case cmd.INS == 0x24 && cmd.P1 == 0x00 && cmd.P2 == 0x81:
		return changeReference(p.PUK, &state.PUK, cmd), nil
	case cmd.INS == 0x2c && cmd.P1 == 0x00 && cmd.P2 == 0x80:
		return fusionResetRetry(p, state, session, cmd), nil
	case cmd.INS == 0x87 && cmd.P1 == 0x08 && cmd.P2 == 0x9b:
		return fusionAuthenticate(p, &state.MGM, session, challenge, cmd)
	case cmd.INS == 0xdb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
		return fusionPutData(p, state, session, cmd)
	default:
		return modelResponse{}, ErrUnmodeled
	}
}

func fusionMetadata(p profile.Profile, state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	selector, rest, ok := parseSelector(cmd.Data, 0x4d)
	if !ok || len(rest) != 0 {
		return responseStatus(swWrongData), nil
	}
	address := appletAddress(p, profile.Admin, profile.SafeNetMetadata, selector)
	binding, ok := p.Binding(address)
	if !ok {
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
		return modelResponse{}, ErrUnmodeled
	}
	data := []byte{0x9a, 0x01, byte(retry.Max), 0x9b, 0x01, byte(retry.Left)}
	return modelResponse{Data: data, SW: swOK, Selector: binding.Address.Selector}, nil
}

func fusionResetRetry(p profile.Profile, state *profile.State, session *cardSession, cmd apdu.Command) modelResponse {
	puk, nextPIN, status := referencePair(cmd)
	if status != swOK {
		return responseStatus(status)
	}
	status = checkReference(p.PUK, &state.PUK, puk)
	if status == swOK {
		state.PIN.Value = bytes.Clone(nextPIN)
		state.PIN.Left = state.PIN.Max
		state.PIN.Blocked = false
	} else if _, rejected := iso7816.IsPINRetryStatus(status); rejected {
		session.pin = false
	}
	return responseStatus(status)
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
	return responseStatus(swOK), nil
}

func fusionPutData(p profile.Profile, state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	selector, value, ok := parseSelector(cmd.Data, 0x5c)
	if !ok {
		return responseStatus(swWrongData), nil
	}
	address := appletAddress(p, profile.PIV, profile.PIVData, selector)
	binding, ok := p.Binding(address)
	if !ok {
		return modelResponse{}, ErrUnmodeled
	}
	resp := modelResponse{SW: swWrongData, Selector: binding.Address.Selector}
	if binding.Kind != profile.PIV53 || !binding.WriteMGM {
		return modelResponse{}, ErrUnmodeled
	}
	if !session.mgm {
		resp.SW = swSecurityStatus
		return resp, nil
	}
	rule := p.Cells[binding.Cell]
	if len(value) > rule.MaxSize || !profile.ValidPIV53(value) {
		return resp, nil
	}
	cell := profile.Cell{Present: true, Data: bytes.Clone(value)}
	if binding.ClearEmpty && bytes.Equal(value, []byte{0x53, 0x00}) {
		cell = profile.Cell{}
	}
	state.Cells = maps.Clone(state.Cells)
	state.Cells[binding.Cell] = cell
	resp.SW = swOK
	return resp, nil
}
