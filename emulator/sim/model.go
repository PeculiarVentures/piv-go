package sim

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"maps"
	"strings"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

const (
	swOK             = 0x9000
	swWrongLength    = 0x6700
	swSecurityStatus = 0x6982
	swConditions     = 0x6985
	swWrongData      = 0x6a80
)

type modelResponse struct {
	Data     []byte
	SW       uint16
	Selector string
}

type cardSession struct {
	selected          [4]string
	pin               bool
	pinFresh          bool // A successful VERIFY available to the next transmitted command.
	mgm               bool
	fusionTransaction fusionTransaction
	fusionECReady     fusionECSetup
	fusionImport      *fusionImportState
}

// fusionTransaction tracks selections and MGM authentication within one
// outer transaction, independently of the carried card session.
type fusionTransaction struct {
	active           bool
	adminSelected    bool
	mgmAuthenticated bool
}

func newCardSession(p profile.Profile) cardSession {
	var session cardSession
	for _, app := range p.Applets {
		if app.Initial {
			session.selected[app.Channel] = app.Name
		}
	}
	return session
}

func responseStatus(sw uint16) modelResponse { return modelResponse{SW: sw} }

// acceptCommand abandons preparations when a transmitted command interrupts their sequence.
func (s *cardSession) acceptCommand(p profile.Profile, cmd apdu.Command) {
	if slot := s.fusionECReady.slot; slot != 0 && !fusionGenerationFollowup(p, slot, cmd) {
		s.fusionECReady = fusionECSetup{}
	}
	if s.fusionImport != nil && !fusionKeyWriteCommand(cmd) {
		s.fusionImport = nil
	}
}

func dispatch(p profile.Profile, state *profile.State, session *cardSession, challenge *[]byte, serial uint32, cmd apdu.Command, pinFresh, joined bool) (modelResponse, error) {
	if !cmd.Proprietary && cmd.INS == 0xa4 && cmd.P1 == 0x04 && cmd.P2 == 0x00 {
		return selectApplet(p, session, challenge, cmd), nil
	}

	name := session.selected[cmd.Channel]
	if name == profile.PIV && !cmd.Proprietary {
		switch {
		case cmd.INS == 0xcb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
			return readPublicData(p, state, serial, cmd)
		case cmd.INS == 0x20 && cmd.P1 == 0x00 && cmd.P2 == 0x80:
			return verifyPIN(p, &state.PIN, session, cmd), nil
		case cmd.INS == 0x24 && cmd.P1 == 0x00 && cmd.P2 == 0x80:
			response := changeReference(p.PIN, &state.PIN, cmd)
			if p.HasPrivateKeyOperations() && response.SW == swOK {
				session.pin = false
			} else {
				session.updatePIN(p.PIN, response.SW)
			}
			return response, nil
		case p.PUK.Max != 0 && cmd.INS == 0x24 && cmd.P1 == 0x00 && cmd.P2 == 0x81:
			return changeReference(p.PUK, &state.PUK, cmd), nil
		case p.PUK.Max != 0 && cmd.INS == 0x2c && cmd.P1 == 0x00 && cmd.P2 == 0x80:
			return resetRetry(p, state, session, cmd), nil
		}
	}

	switch p.Driver {
	case profile.FusionDriver:
		return dispatchFusion(p, state, session, challenge, serial, cmd, joined)
	case profile.YubiKeyDriver:
		return dispatchYubiKey(p, state, session, challenge, serial, cmd, pinFresh)
	default:
		return modelResponse{}, ErrUnmodeled
	}
}

func selectApplet(p profile.Profile, session *cardSession, challenge *[]byte, cmd apdu.Command) modelResponse {
	for _, app := range p.Applets {
		if app.Channel != cmd.Channel || !matchesApplet(app, cmd.Data) {
			continue
		}
		transaction := &session.fusionTransaction
		// Fusion retains MGM across the PIV reselect used after admin
		// discovery, when authentication and admin selection belong to
		// this transaction.
		keepMGM := app.Name == profile.PIV && cmd.Channel == 0 &&
			session.selected[0] == profile.PIV && session.selected[1] == profile.Admin &&
			transaction.adminSelected && transaction.mgmAuthenticated
		session.selected[cmd.Channel] = app.Name
		if transaction.active && cmd.Channel == 1 {
			transaction.adminSelected = app.Name == profile.Admin
		}
		if app.ResetAuth {
			// Transmit has already consumed any fresh PIN Always authorization.
			if !p.PreservePINOnSelect {
				session.pin = false
			}
			if !keepMGM {
				session.mgm = false
				transaction.mgmAuthenticated = false
			}
			session.fusionECReady = fusionECSetup{}
			*challenge = nil
		}
		if p.FusionCrypto && app.Name == profile.Vendor && len(cmd.Data) == 0 {
			return modelResponse{Data: fusionVendorFCI, SW: swOK}
		}
		return modelResponse{Data: app.FCI, SW: swOK}
	}
	return responseStatus(p.SelectMissingSW)
}

func matchesApplet(app profile.Applet, aid []byte) bool {
	if len(aid) == 0 {
		return app.AcceptEmpty
	}
	return bytes.Equal(app.AID, aid) ||
		app.PartialLength == len(aid) && bytes.HasPrefix(app.AID, aid)
}

func appletAddress(p profile.Profile, applet, namespace string, selector []byte) profile.Address {
	app, _ := p.Applet(applet)
	return profile.Address{AID: fmt.Sprintf("%X", app.AID), Namespace: namespace, Selector: fmt.Sprintf("%X", selector)}
}

func parseSelector(data []byte, expected byte) (profileSelector []byte, rest []byte, ok bool) {
	if len(data) < 3 || data[0] != expected {
		return nil, nil, false
	}
	length := int(data[1])
	if length < 1 || length > 4 || len(data) < 2+length {
		return nil, nil, false
	}
	return data[2 : 2+length], data[2+length:], true
}

func readPublicData(p profile.Profile, state *profile.State, serial uint32, cmd apdu.Command) (modelResponse, error) {
	selector, rest, ok := parseSelector(cmd.Data, 0x5c)
	if !ok || len(rest) != 0 {
		return responseStatus(swWrongData), nil
	}
	if p.FusionLifecycle && len(selector) == 1 && selector[0] == 0x7e {
		return modelResponse{Data: fusionDiscovery(p), SW: swOK, Selector: "7E"}, nil
	}
	address := appletAddress(p, profile.PIV, profile.PIVData, selector)
	if binding, ok := p.Binding(address); ok {
		if binding.Kind == profile.Computed && binding.Property == "serial" {
			data := iso7816.EncodeTLV(0x53, fusionSerial(p, serial))
			return modelResponse{Data: data, SW: swOK, Selector: binding.Address.Selector}, nil
		}
		cell := state.Cells[binding.Cell]
		if cell.Present {
			return modelResponse{Data: cell.Data, SW: swOK, Selector: binding.Address.Selector}, nil
		}
		return modelResponse{SW: binding.AbsentSW, Selector: binding.Address.Selector}, nil
	}
	for _, rule := range p.Absence {
		if rule.AID == address.AID && rule.Namespace == address.Namespace &&
			len(selector) == rule.SelectorLen && strings.HasPrefix(address.Selector, rule.Prefix) {
			return responseStatus(rule.SW), nil
		}
	}
	if p.FusionLifecycle && len(selector) == 2 {
		// These two-byte selectors report 6A82 on clear and readback.
		if sw := fusionAbsentResetClearStatus(selector); sw != 0 {
			return modelResponse{SW: sw, Selector: address.Selector}, nil
		}
	}
	return modelResponse{}, ErrUnmodeled
}

func writePublicData(p profile.Profile, state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	selector, value, ok := parseSelector(cmd.Data, 0x5c)
	if !ok {
		return responseStatus(swWrongData), nil
	}
	address := appletAddress(p, profile.PIV, profile.PIVData, selector)
	binding, ok := p.Binding(address)
	if !ok && p.FusionLifecycle && bytes.Equal(value, []byte{0x53, 0x00}) {
		if sw := fusionAbsentResetClearStatus(selector); sw != 0 {
			if !session.mgm {
				sw = swSecurityStatus
			}
			return modelResponse{SW: sw, Selector: address.Selector}, nil
		}
	}
	if !ok || binding.Kind != profile.PIV53 || !binding.WriteMGM {
		return modelResponse{}, ErrUnmodeled
	}
	resp := modelResponse{SW: swWrongData, Selector: binding.Address.Selector}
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

func verifyPIN(p profile.Profile, retry *profile.Retry, session *cardSession, cmd apdu.Command) modelResponse {
	limits := p.PIN
	if p.FusionQualifiedReads && fusionEmptyVerify(cmd) && (cmd.HasLe || retry.Blocked) {
		return responseStatus(retrySW(retry.Left))
	}
	tracksFreshPIN := p.HasPrivateKeyOperations()
	if tracksFreshPIN && len(cmd.Data) != 0 {
		session.pin = false
	}
	if cmd.HasLe || len(cmd.Data) != 0 && len(cmd.Data) != 8 {
		// The profiles assume a malformed presentation with 6700 clears
		// session authorization without spending an attempt.
		if len(cmd.Data) != 0 {
			session.pin = false
		}
		return responseStatus(swWrongLength)
	}
	if len(cmd.Data) == 0 {
		switch {
		case retry.Blocked:
			return responseStatus(limits.BlockedSW)
		case session.pin && !p.PINStatusAlwaysCounter:
			return responseStatus(swOK)
		default:
			return responseStatus(retrySW(retry.Left))
		}
	}
	value := trimReferencePadding(cmd.Data)
	if !profile.ValidReference(value) {
		return responseStatus(swWrongData)
	}
	status := checkReference(limits, retry, value)
	session.updatePIN(limits, status)
	session.pinFresh = tracksFreshPIN && status == swOK
	return responseStatus(status)
}

func (s *cardSession) updatePIN(limits profile.RetryLimits, status uint16) {
	if status == swOK {
		s.pin = true
	} else if _, rejected := iso7816.IsPINRetryStatus(status); rejected || (limits.BlockOnLastFailure && status == limits.BlockedSW) {
		s.pin = false
	}
}

func changeReference(limits profile.RetryLimits, retry *profile.Retry, cmd apdu.Command) modelResponse {
	current, next, status := referencePair(cmd, limits)
	if status != swOK {
		return responseStatus(status)
	}
	status = checkReference(limits, retry, current)
	if status == swOK {
		retry.Value = bytes.Clone(next)
	}
	return responseStatus(status)
}

func resetRetry(p profile.Profile, state *profile.State, session *cardSession, cmd apdu.Command) modelResponse {
	puk, nextPIN, status := referencePair(cmd, p.PIN)
	if status != swOK {
		return responseStatus(status)
	}
	wasBlocked := state.PUK.Blocked
	status = checkReference(p.PUK, &state.PUK, puk)
	if status == swOK {
		state.PIN.Value = bytes.Clone(nextPIN)
		state.PIN.Left = state.PIN.Max
		state.PIN.Blocked = false
		if p.HasPrivateKeyOperations() {
			session.pin = false
		}
	} else if _, rejected := iso7816.IsPINRetryStatus(status); rejected || (!wasBlocked && state.PUK.Blocked) {
		session.pin = false
	}
	return responseStatus(status)
}

func referencePair(cmd apdu.Command, replacement profile.RetryLimits) (current []byte, next []byte, sw uint16) {
	if len(cmd.Data) != 16 || cmd.HasLe {
		return nil, nil, swWrongLength
	}
	current = trimReferencePadding(cmd.Data[:8])
	if !profile.ValidReference(current) {
		return nil, nil, swWrongData
	}
	next = trimReferencePadding(cmd.Data[8:])
	if !replacement.ValidReference(next) {
		if replacement.ReferenceFormat != "" {
			return nil, nil, swConditions
		}
		return nil, nil, swWrongData
	}
	return current, next, swOK
}

func trimReferencePadding(data []byte) []byte {
	for len(data) != 0 && data[len(data)-1] == 0xff {
		data = data[:len(data)-1]
	}
	return data
}

func checkReference(limits profile.RetryLimits, retry *profile.Retry, value []byte) uint16 {
	if retry.Blocked {
		return limits.BlockedSW
	}
	if subtle.ConstantTimeCompare(retry.Value, value) == 1 {
		retry.Left = retry.Max
		return swOK
	}
	useAttempt(retry)
	if retry.Blocked && limits.BlockOnLastFailure {
		return limits.BlockedSW
	}
	return retrySW(retry.Left)
}

func retrySW(left int) uint16 { return 0x63c0 | uint16(min(left, 15)) }

func useAttempt(retry *profile.Retry) {
	retry.Left--
	retry.Blocked = retry.Left == 0
}
