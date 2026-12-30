package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/internal/qualification"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var (
	errGuardPolicy    = errors.New("qualification APDU policy stopped the connection")
	errGuardTransport = errors.New("qualification card transport failed")
	errGuardTrace     = errors.New("qualification trace could not be recorded")
	guardConnections  atomic.Uint64
)

type guard struct {
	mu   sync.Mutex
	card piv.Card
	tc   testCase
	emit emitFunc
	// Set by the connection owner before the guard is used.
	beforeSensitive func() error

	name       string
	stop       error
	connection uint64
	txn        uint64
	frame      uint64
	active     bool
	phaseUsed  bool
	piv        bool
	admin      bool
	vendor     bool

	mgmCount     int
	challengeOK  bool
	mgmResponded bool
	mgmOK        bool
	pinTried     bool
	pinOK        bool
	signed       bool
	authRefused  bool

	writes                                []guardWrite
	writeIndex                            int
	writesTried                           map[guardWriteKey]bool
	generated                             bool
	pendingClear                          uint
	chain                                 *guardChain
	response                              *guardResponse
	interrupted                           bool
	generateResponseLost                  bool
	unmodeled                             bool
	resetPINCtr, resetPUKCtr, resetMGMCtr int
}

type guardChain struct {
	header [3]byte
	data   []byte
}

type guardResponse struct {
	le    int
	count int
	data  []byte // Only a bounded challenge or clear proof needs inspection.
	guardAction
}

type guardFrame = qualification.Frame
type guardEvent = qualification.Exchange

func newGuard(card piv.Card, tc testCase, emit emitFunc) *guard {
	return &guard{
		card: card, tc: tc, emit: emit, name: "read", connection: guardConnections.Add(1),
		writesTried: make(map[guardWriteKey]bool),
	}
}

func (g *guard) phase(name string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stop != nil {
		return g.stop
	}
	if g.response != nil || g.chain != nil || g.pendingClear != 0 || g.challengeOK && !g.mgmResponded {
		return g.block(0)
	}
	if name == "read" {
		g.name = name
		return nil
	}
	if !g.active || !g.piv || g.phaseUsed || !g.DirectAPDUResponses(g) || !g.validPhase(name) {
		return g.block(0)
	}
	g.phaseUsed, g.name = true, name
	g.writes = g.plannedWrites()
	return nil
}

func (g *guard) authCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.mgmCount
}

func (g *guard) halted() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stop != nil
}

func (g *guard) authRejected() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.authRefused
}

func (g *guard) DirectAPDUResponses(transport any) bool {
	direct, ok := g.card.(piv.DirectAPDUCard)
	return transport == g && ok && direct.DirectAPDUResponses(g.card)
}

func (g *guard) Begin() error {
	return g.BeginContext(context.Background())
}

func (g *guard) BeginContext(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stop != nil {
		return g.stop
	}
	if g.active || g.response != nil || g.chain != nil {
		return g.block(0)
	}
	g.txn++
	g.piv, g.admin, g.vendor = false, false, false
	var err error
	if card, ok := g.card.(interface{ BeginContext(context.Context) error }); ok {
		err = card.BeginContext(ctx)
	} else {
		err = g.card.Begin()
	}
	if err != nil {
		g.latch(errGuardTransport)
		_ = g.record(0, "begin", "transport-failure", nil)
		return g.stop
	}
	if err := g.record(0, "begin", "ok", nil); err != nil {
		_ = g.card.End()
		return err
	}
	g.active = true
	return nil
}

func (g *guard) End() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.active {
		return g.block(0)
	}
	g.active = false
	g.piv, g.admin, g.vendor = false, false, false
	defer func() { g.name = "read" }()
	if err := g.card.End(); err != nil {
		g.latch(errGuardTransport)
		_ = g.record(0, "end", "transport-failure", nil)
		return errGuardTransport
	}
	if g.response != nil || g.chain != nil || g.pendingClear != 0 || g.challengeOK && !g.mgmResponded {
		g.latch(errGuardPolicy)
	}
	return g.record(0, "end", "ok", nil)
}

func (g *guard) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.latch(errGuardPolicy)
	if err := g.card.Close(); err != nil {
		return errGuardTransport
	}
	return nil
}

// Transmit checks each SDK frame and forwards it once, preserving the
// direct status boundary used by the SDK for slot and operation evidence.
func (g *guard) Transmit(raw []byte) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stop != nil {
		return nil, errors.Join(iso7816.ErrNotTransmitted, g.stop)
	}
	g.frame++
	number := g.frame
	// Every planned command is short. Fusion stops responding after an
	// extended GENERAL AUTHENTICATE.
	if len(raw) > 261 {
		return nil, g.block(number)
	}
	cmd, err := iso7816.ParseCommand(raw)
	if err != nil || !bytes.Equal(cmd.Bytes(), raw) {
		return nil, g.block(number)
	}
	action, ok := g.allow(cmd)
	if !ok {
		a := guardAction{kind: "blocked-command"}
		if cmd.Ins == 0xcb {
			a.tag, _, _ = resetObject(cmd, 0x4d)
		}
		_ = g.trace(number, cmd, a, nil, "not-transmitted")
		return nil, g.block(number)
	}
	if action.critical() && g.beforeSensitive != nil {
		if err := g.beforeSensitive(); err != nil {
			g.latch(errStopMarker)
			_ = g.trace(number, cmd, action, nil, "stop-marker-failure")
			return nil, errors.Join(iso7816.ErrNotTransmitted, errStopMarker)
		}
		g.beforeSensitive = nil
	}

	if g.tc.Mode == "interrupt" && g.name == "import" && action.kind == "put-data" && !action.continuation && g.writeIndex >= g.tc.StopAfter {
		g.interrupted = true
		// No frame of the next component may reach the card. allowChain
		// may have staged its first fragment locally before this cutoff.
		g.chain = nil
		_ = g.trace(number, cmd, action, nil, "planned-interruption-not-transmitted")
		return nil, errors.Join(iso7816.ErrNotTransmitted, qualifyFailure("PLANNED_INTERRUPTION", "planned stop between component writes"))
	}
	g.admit(action)
	response, err := g.transmit(raw)
	if err != nil {
		g.generateResponseLost = action.kind == "generate" && !errors.Is(err, iso7816.ErrNotTransmitted)
		g.unmodeled = errors.Is(err, sim.ErrUnmodeled)
		g.latch(errGuardTransport)
		_ = g.trace(number, cmd, action, nil, "transport-failure")
		if len(response) == 0 && errors.Is(err, iso7816.ErrNotTransmitted) {
			if action.kind == "mgm-challenge" && !action.continuation {
				g.mgmCount--
			}
			return nil, errors.Join(iso7816.ErrNotTransmitted, errGuardTransport)
		}
		return nil, errGuardTransport
	}
	if len(response) < 2 {
		g.latch(errGuardTransport)
		_ = g.trace(number, cmd, action, response, "malformed-response")
		return nil, errGuardTransport
	}
	outcome := g.observe(action, response[:len(response)-2], responseStatus(response))
	if err := g.trace(number, cmd, action, response, outcome); err != nil {
		return nil, err
	}
	return response, nil
}

func (g *guard) transmit(raw []byte) ([]byte, error) {
	// Suppress the native logger for SDK operations with ordinary trackers.
	if card, ok := g.card.(interface {
		TransmitWithoutAPDULogging(any, []byte) ([]byte, bool, error)
	}); ok {
		if response, handled, err := card.TransmitWithoutAPDULogging(g.card, raw); handled || response != nil || err != nil {
			return response, err
		}
	}
	return g.card.Transmit(raw)
}

func (g *guard) admit(action guardAction) {
	if action.intermediate || action.continuation {
		return
	}
	switch action.kind {
	case "select-piv":
		g.piv = false
	case "select-admin":
		g.admin = false
	case "select-vendor":
		g.vendor = false
	case "mgm-challenge":
		if g.name == "reset-token" {
			g.challengeOK = false
			g.mgmResponded = false
			g.mgmOK = false
		}
		g.mgmCount++
	case "mgm-response":
		g.mgmResponded = true
	case "verify-pin":
		g.pinTried = true
	case "sign", "agreement":
		g.signed = true
	case "reset-pin":
		g.resetPINCtr++
	case "reset-puk":
		g.resetPUKCtr++
	case "reset-mgm":
		g.resetMGMCtr++
	case "generate":
		g.generated = true
	case "put-data":
		g.writesTried[action.write] = true
		if len(g.writes) != 0 {
			g.writeIndex++
		}
	}
}

func (g *guard) observe(action guardAction, data []byte, status uint16) string {
	if action.intermediate {
		if status == 0x9000 && len(data) == 0 {
			return "ok"
		}
		g.latch(errGuardPolicy)
		return "rejected-chain"
	}
	pending := g.response
	if pending == nil {
		pending = &guardResponse{guardAction: action}
	}
	if action.kind == "mgm-challenge" || action.clearProof {
		if len(pending.data)+len(data) > 64 {
			g.latch(errGuardPolicy)
			return "invalid-response"
		}
		pending.data = append(pending.data, data...)
	}
	if status>>8 == 0x61 {
		pending.le = int(status & 0xff)
		if pending.le == 0 {
			pending.le = 256
		}
		pending.count++
		g.response = pending
		return "continued"
	}
	g.response = nil
	if action.clearProof {
		if status == 0x9000 && bytes.Equal(pending.data, []byte{0x53, 0x00}) ||
			!action.continuation && len(data) == 0 && publicAbsence(status) {
			g.pendingClear = 0
			return "clear-confirmed"
		}
		g.latch(errGuardPolicy)
		return "clear-unconfirmed"
	}
	if status != 0x9000 {
		g.authRefused = action.credential()
		switch {
		case action.kind == "put-data" && action.emptyClear && !action.chained && !action.continuation && len(data) == 0 && publicAbsence(status):
			g.pendingClear = action.tag
			return "clear-readback-required"
		case g.name == "direct-generate" && action.kind == "generate":
			return "direct-card-refusal"
		case g.name == "agreement" && action.kind == "agreement":
			return "direct-card-refusal"
		case action.critical() || action.continuation:
			g.latch(errGuardPolicy)
		}
		return "rejected"
	}
	switch action.kind {
	case "select-piv":
		g.piv = true
	case "select-admin":
		g.admin = true
	case "select-vendor":
		g.vendor = true
	case "mgm-challenge":
		challenge, rest, ok := guardTLV(pending.data, 0x7C)
		if !ok || len(rest) != 0 || !(exactGuardField(challenge, 0x81, 16) || exactGuardField(challenge, 0x80, 16)) {
			g.latch(errGuardPolicy)
			return "invalid-response"
		}
		g.challengeOK = true
	case "mgm-response":
		g.mgmOK = true
	case "verify-pin":
		g.pinOK = true
	}
	return "ok"
}

func publicAbsence(status uint16) bool {
	return status == iso7816.SwWrongData || status == iso7816.SwFileNotFound || status == iso7816.SwReferencedDataNotFound
}

func responseStatus(response []byte) uint16 {
	return uint16(response[len(response)-2])<<8 | uint16(response[len(response)-1])
}

func (g *guard) trace(number uint64, cmd *iso7816.Command, action guardAction, response []byte, result string) error {
	if action.credential() {
		return g.record(number, action.kind, result, nil)
	}
	frame := &guardFrame{
		Header: fmt.Sprintf("%02X%02X%02X%02X", cmd.Cla, cmd.Ins, cmd.P1, cmd.P2),
		Tag:    guardTag(action.tag), Template: guardTag(action.template), Component: guardTag(action.component),
		Lc: len(cmd.Data), Le: cmd.Le, Extended: len(cmd.Data) > 255,
		Chained: action.chained, Continuation: action.continuation,
		ResponseLen: len(response),
	}
	if len(response) >= 2 {
		frame.SW = fmt.Sprintf("%04X", responseStatus(response))
	}
	return g.record(number, action.kind, result, frame)
}

func guardTag(tag uint) string {
	if tag == 0 {
		return ""
	}
	return fmt.Sprintf("%02X", tag)
}

func (g *guard) record(number uint64, kind, result string, frame *guardFrame) error {
	if g.emit == nil {
		return nil
	}
	err := g.emit("apdu", guardEvent{
		Connection: g.connection, Transaction: g.txn, Frame: number,
		Phase: g.name, Kind: kind, Result: result, APDU: frame,
	})
	if err != nil {
		g.latch(errGuardTrace)
		return errGuardTrace
	}
	return nil
}

func (g *guard) latch(err error) {
	if g.stop == nil {
		g.stop = err
	}
	g.chain = nil
	g.response = nil
}

func (g *guard) block(number uint64) error {
	g.latch(errGuardPolicy)
	_ = g.record(number, "blocked", "not-transmitted", nil)
	return errors.Join(iso7816.ErrNotTransmitted, g.stop)
}

var _ piv.DirectAPDUCard = (*guard)(nil)
