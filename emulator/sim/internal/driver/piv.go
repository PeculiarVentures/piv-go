package driver

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"fmt"
	"maps"
	"strings"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	SWOK             = 0x9000
	SWWrongLength    = 0x6700
	SWSecurityStatus = 0x6982
	SWConditions     = 0x6985
	SWWrongData      = 0x6a80
)

func MatchApplet(app profile.Applet, aid []byte) bool {
	if len(aid) == 0 {
		return app.AcceptEmpty
	}
	return bytes.Equal(app.AID, aid) ||
		app.PartialLength == len(aid) && bytes.HasPrefix(app.AID, aid)
}

func AppletAddress(p profile.Profile, applet, namespace string, selector []byte) profile.Address {
	app, _ := p.Applet(applet)
	return profile.Address{AID: fmt.Sprintf("%X", app.AID), Namespace: namespace, Selector: fmt.Sprintf("%X", selector)}
}

func ParseSelector(data []byte, expected byte) (profileSelector []byte, rest []byte, ok bool) {
	if len(data) < 3 || data[0] != expected {
		return nil, nil, false
	}
	length := int(data[1])
	if length < 1 || length > 4 || len(data) < 2+length {
		return nil, nil, false
	}
	return data[2 : 2+length], data[2+length:], true
}

func readPublicData(p profile.Profile, state *profile.State, cmd apdu.Command) (Reply, error) {
	selector, rest, ok := ParseSelector(cmd.Data, 0x5c)
	if !ok || len(rest) != 0 {
		return Status(SWWrongData), nil
	}
	address := AppletAddress(p, profile.PIV, profile.PIVData, selector)
	if binding, ok := p.Binding(address); ok && binding.Kind != profile.Computed {
		cell := state.Cells[binding.Cell]
		if cell.Present {
			return Reply{Data: cell.Data, SW: SWOK, Selector: binding.Address.Selector}, nil
		}
		return Reply{SW: binding.AbsentSW, Selector: binding.Address.Selector}, nil
	}
	for _, rule := range p.Absence {
		if rule.AID == address.AID && rule.Namespace == address.Namespace &&
			len(selector) == rule.SelectorLen && strings.HasPrefix(address.Selector, rule.Prefix) {
			return Status(rule.SW), nil
		}
	}
	return Reply{}, ErrUnmodeled
}

func WritePublicData(p profile.Profile, state *profile.State, session *Session, cmd apdu.Command) (Reply, error) {
	selector, value, ok := ParseSelector(cmd.Data, 0x5c)
	if !ok {
		return Status(SWWrongData), nil
	}
	address := AppletAddress(p, profile.PIV, profile.PIVData, selector)
	binding, ok := p.Binding(address)
	if !ok || binding.Kind != profile.PIV53 || !binding.WriteMGM {
		return Reply{}, ErrUnmodeled
	}
	resp := Reply{SW: SWWrongData, Selector: binding.Address.Selector}
	if !session.MGM {
		resp.SW = SWSecurityStatus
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
	state.SetCell(binding.Cell, rule, cell)
	resp.SW = SWOK
	return resp, nil
}

func verifyPIN(p profile.Profile, retry *profile.Retry, session *Session, cmd apdu.Command) Reply {
	limits := p.PIN
	tracksFreshPIN := p.TracksPINFresh
	if tracksFreshPIN && len(cmd.Data) != 0 {
		session.PIN = false
	}
	if cmd.HasLe || len(cmd.Data) != 0 && len(cmd.Data) != 8 {
		// The profiles assume a malformed presentation with 6700 clears
		// session authorization without spending an attempt.
		if len(cmd.Data) != 0 {
			session.PIN = false
		}
		return Status(SWWrongLength)
	}
	if len(cmd.Data) == 0 {
		switch {
		case retry.Blocked:
			return Status(limits.BlockedSW)
		case session.PIN && !p.PINStatusAlwaysCounter:
			return Status(SWOK)
		default:
			return Status(RetrySW(retry.Left))
		}
	}
	value := TrimReferencePadding(cmd.Data)
	if !profile.ValidReference(value) {
		return Status(SWWrongData)
	}
	status := CheckReference(limits, retry, value)
	session.updatePIN(limits, status)
	session.PINFresh = tracksFreshPIN && status == SWOK
	return Status(status)
}

func (s *Session) updatePIN(limits profile.RetryLimits, status uint16) {
	if status == SWOK {
		s.PIN = true
	} else if _, rejected := iso7816.IsPINRetryStatus(status); rejected || (limits.BlockOnLastFailure && status == limits.BlockedSW) {
		s.PIN = false
	}
}

func changeReference(limits profile.RetryLimits, retry *profile.Retry, cmd apdu.Command) Reply {
	current, next, status := referencePair(cmd, limits)
	if status != SWOK {
		return Status(status)
	}
	status = CheckReference(limits, retry, current)
	if status == SWOK {
		retry.Value = bytes.Clone(next)
	}
	return Status(status)
}

func resetRetry(p profile.Profile, state *profile.State, session *Session, cmd apdu.Command) Reply {
	puk, nextPIN, status := referencePair(cmd, p.PIN)
	if status != SWOK {
		return Status(status)
	}
	wasBlocked := state.PUK.Blocked
	status = CheckReference(p.PUK, &state.PUK, puk)
	if status == SWOK {
		state.PIN.Value = bytes.Clone(nextPIN)
		state.PIN.Left = state.PIN.Max
		state.PIN.Blocked = false
		if p.TracksPINFresh {
			session.PIN = false
		}
	} else if _, rejected := iso7816.IsPINRetryStatus(status); rejected || (!wasBlocked && state.PUK.Blocked) {
		session.PIN = false
	}
	return Status(status)
}

func referencePair(cmd apdu.Command, replacement profile.RetryLimits) (current []byte, next []byte, sw uint16) {
	if len(cmd.Data) != 16 || cmd.HasLe {
		return nil, nil, SWWrongLength
	}
	current = TrimReferencePadding(cmd.Data[:8])
	if !profile.ValidReference(current) {
		return nil, nil, SWWrongData
	}
	next = TrimReferencePadding(cmd.Data[8:])
	if !replacement.ValidReference(next) {
		if replacement.ReferenceFormat != "" {
			return nil, nil, SWConditions
		}
		return nil, nil, SWWrongData
	}
	return current, next, SWOK
}

// TrimReferencePadding removes trailing FF bytes from a padded reference.
func TrimReferencePadding(data []byte) []byte {
	for len(data) != 0 && data[len(data)-1] == 0xff {
		data = data[:len(data)-1]
	}
	return data
}

// CheckReference compares a credential and updates its retry counter.
func CheckReference(limits profile.RetryLimits, retry *profile.Retry, value []byte) uint16 {
	if retry.Blocked {
		return limits.BlockedSW
	}
	if subtle.ConstantTimeCompare(retry.Value, value) == 1 {
		retry.Left = retry.Max
		return SWOK
	}
	UseAttempt(retry)
	if retry.Blocked && limits.BlockOnLastFailure {
		return limits.BlockedSW
	}
	return RetrySW(retry.Left)
}

func RetrySW(left int) uint16 { return 0x63c0 | uint16(min(left, 15)) }

func UseAttempt(retry *profile.Retry) {
	retry.Left--
	retry.Blocked = retry.Left == 0
}

func AuthStep(data []byte) byte {
	step, _ := AuthValue(data)
	return step
}

func AuthValue(data []byte) (byte, []byte) {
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

func KeyPublicTemplate(algorithm byte, public crypto.PublicKey) ([]byte, error) {
	object, err := piv.EncodePublicKeyObject(algorithm, public)
	if err != nil {
		return nil, err
	}
	// The standalone object embeds the same public template used by GENERATE.
	inner, ok := profile.FixedTLV(object, 0x53)
	if !ok {
		return nil, fmt.Errorf("invalid generated emulator public object")
	}
	fields, err := iso7816.ParseAllTLV(inner)
	if err != nil {
		return nil, err
	}
	template := iso7816.FindTag(fields, 0x7f49)
	if template == nil {
		return nil, fmt.Errorf("generated emulator public object missing public key template")
	}
	return iso7816.EncodeTLV(template.Tag, template.Value), nil
}

func IsRSAAlgorithm(algorithm byte) bool {
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072, piv.AlgRSA4096:
		return true
	default:
		return false
	}
}

// PIVRoute supplies the common classification and PIV command handlers.
// The driver can select a different rule for any frame.
func PIVRoute(p profile.Profile, s *Session, cmd apdu.Command) Route {
	route := Route{Class: pivClass(cmd)}
	if !cmd.Proprietary && cmd.INS == 0xa4 && cmd.P1 == 0x04 && cmd.P2 == 0x00 {
		route.Run = selectApplet
		return route
	}
	if cmd.Proprietary || s.Selected[cmd.Channel] != profile.PIV {
		return route
	}
	switch {
	case cmd.INS == 0xcb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
		route.Run = func(e *Exchange) (Reply, error) {
			return readPublicData(e.Profile, e.State, e.Command)
		}
	case cmd.INS == 0x20 && cmd.P1 == 0x00 && cmd.P2 == 0x80:
		route.Run = func(e *Exchange) (Reply, error) {
			return verifyPIN(e.Profile, &e.State.PIN, e.Session, e.Command), nil
		}
	case cmd.INS == 0x24 && cmd.P1 == 0x00 && cmd.P2 == 0x80:
		route.Run = changePIN
	case p.PUK.Max != 0 && cmd.INS == 0x24 && cmd.P1 == 0x00 && cmd.P2 == 0x81:
		route.Run = func(e *Exchange) (Reply, error) {
			return changeReference(e.Profile.PUK, &e.State.PUK, e.Command), nil
		}
	case p.PUK.Max != 0 && cmd.INS == 0x2c && cmd.P1 == 0x00 && cmd.P2 == 0x80:
		route.Run = func(e *Exchange) (Reply, error) {
			return resetRetry(e.Profile, e.State, e.Session, e.Command), nil
		}
	}
	return route
}

func pivClass(cmd apdu.Command) Class {
	switch cmd.INS {
	case 0xa4:
		return CommandSelect
	case 0xcb:
		if cmd.Proprietary {
			return CommandMetadata
		}
		return CommandGetData
	case 0xdb:
		if cmd.Chain {
			return CommandPutData
		}
		return CommandPutDataFinal
	case 0xf7:
		return CommandMetadata
	case 0x20:
		return CommandVerify
	case 0x24:
		return CommandChangeRef
	case 0x2c:
		return CommandResetRetry
	case 0xc0:
		return CommandGetResponse
	default:
		return CommandVendor
	}
}

func selectApplet(e *Exchange) (Reply, error) {
	p, cmd := e.Profile, e.Command
	for _, app := range p.Applets {
		if app.Channel != cmd.Channel || !MatchApplet(app, cmd.Data) {
			continue
		}
		e.Session.Selected[cmd.Channel] = app.Name
		if app.ResetAuth {
			if !p.PreservePINOnSelect {
				e.Session.PIN = false
			}
			e.Session.MGM = false
			*e.Challenge = nil
		}
		return Reply{Data: app.FCI, SW: SWOK}, nil
	}
	return Status(p.SelectMissingSW), nil
}

func changePIN(e *Exchange) (Reply, error) {
	limits := e.Profile.PIN
	response := changeReference(limits, &e.State.PIN, e.Command)
	if e.Profile.TracksPINFresh && response.SW == SWOK {
		e.Session.PIN = false
	} else {
		e.Session.updatePIN(limits, response.SW)
	}
	return response, nil
}

func Status(sw uint16) Reply { return Reply{SW: sw} }

func CanChainPIV(s *Session, cmd apdu.Command) bool {
	return cmd.CLA&^0x10 == 0 && s.Selected[cmd.Channel] == profile.PIV
}
