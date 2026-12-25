package sim

import (
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/engine"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var _ piv.DirectAPDUCard = (*Conn)(nil)

// Conn exchanges APDU frames on one virtual card connection. Use the handle
// returned by Connect as a pointer.
type Conn struct {
	dev          *Device
	number       uint64
	retired      error
	unusable     bool
	transactions uint64
	framing      engine.Framing
	challenge    []byte
	chainPIN     bool
	rsa2048Chunk int
}

func (*Conn) String() string   { return "sim.Conn" }
func (*Conn) GoString() string { return "sim.Conn" }

// DirectAPDUResponses attests to one direct response per successful exchange.
func (c *Conn) DirectAPDUResponses(transport any) bool { return c == transport }

// Begin acquires a virtual transaction.
func (c *Conn) Begin() error { return c.BeginContext(context.Background()) }

// BeginContext acquires a transaction after pending exchanges, subject to ctx.
func (c *Conn) BeginContext(ctx context.Context) error {
	d := c.dev
	canceled := ctx.Done()
	select {
	case <-canceled:
		return ctx.Err()
	case d.gate <- struct{}{}:
	}
	select {
	case <-canceled:
		d.unlock()
		return ctx.Err()
	default:
	}
	defer d.unlock()
	if err := c.available(); err != nil {
		return err
	}
	if c.transactions == 0 {
		c.discardFusionImport()
		d.session.fusionTransaction = fusionTransaction{active: d.snapshot.Profile.FusionLifecycle}
	}
	c.transactions++
	return nil
}

// End releases one level of a virtual transaction.
func (c *Conn) End() error {
	d := c.dev
	d.lock()
	defer d.unlock()
	if err := c.live(); err != nil {
		return err
	}
	if c.transactions == 0 {
		return ErrNoTransaction
	}
	c.transactions--
	if c.transactions == 0 {
		c.discardFusionImport()
		d.session.fusionTransaction = fusionTransaction{}
	}
	d.markMatches("", false)
	if fault := d.takeFault("", FaultEndFails); fault.Point != "" {
		c.damage()
		d.events.append(Event{
			Kind: "end", Connection: c.number, Fault: fault.Point,
			RevisionBefore: d.revision, RevisionAfter: d.revision,
		})
		return ErrTransport
	}
	return nil
}

// Close discards the connection's transaction levels and framing state.
func (c *Conn) Close() error {
	d := c.dev
	d.lock()
	defer d.unlock()
	c.retire(ErrClosed)
	return nil
}

func (c *Conn) retire(cause error) {
	if c.retired == nil {
		c.retired = cause
		c.transactions = 0
		c.damage()
	}
	if c.dev.active == c {
		c.dev.active = nil
	}
}

func (c *Conn) damage() {
	c.unusable = true
	c.framing = engine.Framing{}
	c.challenge = nil
	c.chainPIN = false
	c.discardFusionImport()
	c.dev.session.fusionTransaction = fusionTransaction{}
}

func (c *Conn) discardFusionImport() {
	if c.dev.snapshot.Profile.FusionCrypto {
		c.dev.session.fusionImport = nil
		c.dev.session.fusionECReady = fusionECSetup{}
		c.framing.DiscardCommand(0xdb)
	}
}

func (c *Conn) available() error {
	if err := c.live(); err != nil {
		return err
	}
	if c.unusable {
		return ErrUnusable
	}
	return nil
}

func (c *Conn) live() error {
	if c.retired != nil {
		return c.retired
	}
	if c.dev.active != c || c.dev.stopped != nil {
		return ErrClosed
	}
	return nil
}

// Transmit exchanges one APDU without retrying, following continuations, or
// combining output from more than one frame.
func (c *Conn) Transmit(raw []byte) ([]byte, error) {
	d := c.dev
	d.lock()
	defer d.unlock()
	if err := c.available(); err != nil {
		return nil, notTransmitted{err}
	}

	e := Event{
		Kind: "apdu", Connection: c.number,
		RevisionBefore: d.revision, RevisionAfter: d.revision,
	}
	var publication store.Publication
	defer func() {
		d.events.append(e)
		d.notePublication(publication, e)
	}()

	p := d.snapshot.Profile
	cmd, err := apdu.Parse(raw)
	if len(raw) >= 4 {
		e.Header = &APDUHeader{CLA: cmd.CLA, INS: cmd.INS, P1: cmd.P1, P2: cmd.P2}
	}
	if err != nil {
		e.Class = CommandVendor
		return nil, c.unmodeled(&e, ReasonMalformedAPDU)
	}
	if !cmd.SupportedClass() || cmd.Extended && !p.Extended {
		e.Class = CommandVendor
		return nil, c.unmodeled(&e, ReasonUnsupportedAPDU)
	}
	e.Class = commandClass(p, cmd)
	d.markMatches(e.Class, false)
	if f := d.takeFault(e.Class, FaultRejectBefore); f.Point != "" {
		e.Fault = f.Point
		c.discardFusionImport()
		return nil, notTransmitted{ErrTransport}
	}
	// PIN Always binds to the next transmitted command, starting at its
	// first frame. Rejecting or abandoning that command consumes the PIN.
	pinFresh := d.session.pinFresh
	d.session.pinFresh = false
	signChain := (yubiKeySigningCommand(p, cmd) || fusionSigningCommand(p, cmd)) && isRSAAlgorithm(cmd.P1)
	putChain := p.PUTDataChaining && cmd.INS == 0xdb && cmd.P1 == 0x3f && cmd.P2 == 0xff
	importChain := len(p.YubiKeyImportAlgorithms) != 0 && cmd.INS == piv.InsImportKey
	canChain := (signChain || putChain || importChain) && cmd.CLA&^0x10 == 0 && d.session.selected[cmd.Channel] == profile.PIV
	if p.FusionCrypto && putChain && canChain && cmd.Chain && !cmd.Extended && cmd.HasLe && cmd.Le == 256 {
		// The vendor sends short Le=00 on intermediate PUT DATA frames.
		// Like the SDK form without Le, that frame can only return a status.
		cmd.HasLe, cmd.Le = false, -1
	}
	continuationLimit := p.MaxResponse
	if p.MaxContinuationResponse != 0 {
		continuationLimit = p.MaxContinuationResponse
	}
	cmd, reply, joined, err := c.framing.Prepare(cmd, canChain, p.MaxCommand, continuationLimit)
	if err != nil {
		return nil, c.unmodeled(&e, ReasonFraming)
	}
	if cmd.Chain {
		if !joined {
			c.chainPIN = signChain && pinFresh
		}
	} else {
		if joined {
			pinFresh = c.chainPIN
		}
		c.chainPIN = false
	}
	if reply != nil {
		if cmd.Chain {
			// The follow-up GENERATE and public alias clears are single frames.
			d.session.fusionECReady = fusionECSetup{}
		} else {
			c.discardFusionImport()
		}
		e.SW = binary.BigEndian.Uint16(reply[len(reply)-2:])
		return reply, nil
	}

	before := d.snapshot.Current
	// Counters are values. Model handlers replace credential byte slices
	// and copy the cell map before replacing an object, so reads can share
	// the persisted state without changing it or copying its payloads.
	next := before
	boundary := d.session
	boundary.acceptCommand(p, cmd)
	session := boundary
	challenge := slices.Clone(c.challenge)
	out, err := dispatch(p, &next, &session, &challenge, d.snapshot.Identity.Serial, cmd, pinFresh, joined)
	if errors.Is(err, ErrUnmodeled) {
		return nil, c.unmodeled(&e, ReasonUnmodeled)
	}
	if err != nil || out.SW == 0 {
		return nil, c.unmodeled(&e, ReasonDispatch)
	}
	e.Selector = out.Selector
	if out.SW == swOK && p.FusionCrypto && e.Class == CommandSign &&
		cmd.CLA == 0 && cmd.Extended && !joined && cmd.P1 == piv.AlgRSA3072 && len(cmd.Data) == 394 {
		// The observed single extended RSA-3072 command received no response.
		c.damage()
		return nil, ErrTransport
	}
	firstResponseLimit := p.MaxResponse
	chunks := p.RSA2048FirstResponseChunks
	variableRSA2048 := len(chunks) != 0 && out.SW == swOK && signChain && cmd.P1 == piv.AlgRSA2048 && cmd.Channel == 0
	if variableRSA2048 {
		firstResponseLimit = chunks[c.rsa2048Chunk]
	}
	// Stage the outgoing continuation independently of the framing already
	// consumed by the incoming command.
	responseFraming := c.framing
	reply, applied, err := responseFraming.Reply(cmd, out.Data, out.SW, p.Le, firstResponseLimit, p.SaturateResponseHint)
	if err != nil {
		return nil, c.unmodeled(&e, ReasonFraming)
	}
	if applied {
		changed := !reflect.DeepEqual(before, next)
		if changed {
			if err := profile.Validate(p, next); err != nil {
				return nil, c.unmodeled(&e, ReasonStateValidation)
			}
		}
		d.markMatches(e.Class, true)
		if fault := d.takeFault(e.Class, FaultReplyStatus); fault.Point != "" {
			d.session = boundary
			e.Fault, e.SW = fault.Point, fault.SW
			return engine.Response(nil, e.SW), nil
		}
		c.framing = responseFraming
		var fault Fault
		if changed {
			publication, fault, err = c.commitCommand(&e, next)
			if err != nil {
				return nil, err
			}
			e.RevisionAfter = d.revision
			e.CounterChanges = changedCounters(before, next)
		}
		d.session = session
		c.challenge = challenge
		if variableRSA2048 {
			// Cycle through recorded first-fragment sizes so regression runs
			// exercise both one and two continuations deterministically.
			c.rsa2048Chunk = (c.rsa2048Chunk + 1) % len(chunks)
		}
		if fault.Point == FaultDropAfterCommit {
			e.Fault = fault.Point
			c.damage()
			return nil, ErrTransport
		}
	}
	e.SW = binary.BigEndian.Uint16(reply[len(reply)-2:])
	return reply, nil
}

func (c *Conn) commitCommand(e *Event, next profile.State) (store.Publication, Fault, error) {
	d := c.dev
	f := d.takeFault(e.Class, FaultAbortBeforeCommit, FaultDropAfterCommit, FaultCommitUnknown)
	if f.Point == FaultAbortBeforeCommit {
		e.Fault = f.Point
		c.damage()
		return store.Publication{}, f, ErrTransport
	}
	if f.Point == FaultCommitUnknown {
		if f.CommitNew {
			// Publish without revealing the resulting revision to the device.
			if _, _, err := d.publish(next); err != nil {
				e.Fault = d.commitFailure(err)
				c.damage()
				return store.Publication{}, f, err
			}
		}
		e.Fault = d.commitFailure(store.ErrCommitUnknown)
		return store.Publication{}, f, store.ErrCommitUnknown
	}
	publication, err := d.commit(next)
	if err != nil {
		e.Fault = d.commitFailure(err)
		c.damage()
		return store.Publication{}, f, err
	}
	return publication, f, nil
}

func (c *Conn) unmodeled(e *Event, reason EventReason) error {
	e.Kind, e.Reason = "unmodeled", reason
	c.dev.unmodeled++
	c.dev.session.pinFresh = false
	c.damage()
	return ErrUnmodeled
}

func commandClass(p profile.Profile, c apdu.Command) CommandClass {
	modernYubiKey := p.YubiKeyManagementAlgorithm != 0 && !c.Proprietary
	switch c.INS {
	case 0xA4:
		return CommandSelect
	case 0xCB:
		if c.Proprietary {
			return CommandMetadata
		}
		return CommandGetData
	case 0xDB:
		if c.Chain {
			return CommandPutData
		}
		return CommandPutDataFinal
	case 0xF7:
		return CommandMetadata
	case 0x20:
		return CommandVerify
	case 0x24:
		return CommandChangeRef
	case 0x2C:
		return CommandResetRetry
	case 0x47:
		if modernYubiKey || p.FusionCrypto && !c.Proprietary {
			return CommandGenerateKey
		}
	case piv.InsImportKey:
		if (p.YubiKeyQualifiedCrypto || len(p.YubiKeyImportAlgorithms) != 0) && !c.Proprietary {
			return CommandImportKey
		}
	case 0x87:
		if yubiKeySigningCommand(p, c) || fusionSigningCommand(p, c) {
			return CommandSign
		}
		if p.YubiKeyX25519Agreement && c.P1 == piv.AlgX25519 && c.P2 != byte(piv.SlotManagement) && !c.Proprietary {
			return CommandKeyAgreement
		}
		if c.P2 == byte(piv.SlotManagement) && (c.P1 == piv.AlgAES128 || modernYubiKey) {
			switch fusionAuthStep(c.Data) {
			case 0x81:
				return CommandGAChallenge
			case 0x82:
				return CommandGAResponse
			}
		}
	case 0xC0:
		return CommandGetResponse
	case 0xF6:
		if modernYubiKey && c.P1 == 0xFF {
			return CommandDeleteKey
		}
	case 0xFF:
		if modernYubiKey && c.P1 == 0xFF {
			return CommandSetManagementKey
		}
	}
	return CommandVendor
}

type notTransmitted struct{ cause error }

func (e notTransmitted) Error() string { return e.cause.Error() }

func (e notTransmitted) Is(target error) bool {
	return target == iso7816.ErrNotTransmitted || errors.Is(e.cause, target)
}
