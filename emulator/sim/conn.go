package sim

import (
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/engine"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var _ piv.DirectAPDUCard = (*Conn)(nil)

// Conn exchanges APDU frames on one virtual card connection. Use the handle
// returned by Connect as a pointer.
type Conn struct {
	dev             *Device
	number          uint64
	retired         error
	unusable        bool
	transactions    uint64
	framing         engine.Framing
	challenge       []byte
	chainPIN        bool
	connectionState any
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
		c.boundary(&d.session, driver.BoundaryBegin, apdu.Command{})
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
		c.boundary(&d.session, driver.BoundaryEnd, apdu.Command{})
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
	c.retire(ErrClosed, driver.BoundaryDamage)
	return nil
}

func (c *Conn) retire(cause error, kind driver.BoundaryKind) {
	if c.retired == nil {
		c.retired = cause
		c.transactions = 0
		c.invalidate(kind)
	}
	if c.dev.active == c {
		c.dev.active = nil
	}
}

func (c *Conn) damage() {
	c.invalidate(driver.BoundaryDamage)
}

func (c *Conn) invalidate(kind driver.BoundaryKind) {
	c.unusable = true
	c.framing = engine.Framing{}
	c.challenge = nil
	c.chainPIN = false
	c.boundary(&c.dev.session, kind, apdu.Command{})
}

func (c *Conn) boundary(session *driver.Session, kind driver.BoundaryKind, cmd apdu.Command) {
	d := c.dev
	if ins := d.driver.Boundary(d.profile, session, driver.Boundary{Kind: kind, Command: cmd}); ins != 0 {
		c.framing.DiscardCommand(ins)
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

	p := d.profile
	cmd, err := apdu.Parse(raw)
	if len(raw) >= 4 {
		e.Header = &APDUHeader{CLA: cmd.CLA, INS: cmd.INS, P1: cmd.P1, P2: cmd.P2}
	}
	if err != nil {
		e.Class = CommandVendor
		return nil, c.unmodeled(&e, ReasonMalformedAPDU)
	}
	supportedClass := cmd.SupportedClass()
	if acceptor, ok := d.driver.(driver.CommandClassAcceptor); !supportedClass && ok {
		supportedClass = acceptor.AcceptCommandClass(p, cmd)
	}
	if !supportedClass || cmd.Extended && !p.Extended {
		e.Class = CommandVendor
		return nil, c.unmodeled(&e, ReasonUnsupportedAPDU)
	}
	route := d.driver.Route(p, &d.session, cmd)
	e.Class = CommandClass(route.Class)
	d.markMatches(e.Class, false)
	if f := d.takeFault(e.Class, FaultRejectBefore); f.Point != "" {
		e.Fault = f.Point
		c.boundary(&d.session, driver.BoundaryReject, cmd)
		return nil, notTransmitted{ErrTransport}
	}
	// PIN Always binds to the next transmitted command, starting at its
	// first frame.
	pinFresh := d.session.PINFresh
	d.session.PINFresh = false
	if route.Chain && route.ChainLe && cmd.Chain && !cmd.Extended && cmd.HasLe && cmd.Le == 256 {
		// This route permits Le=00 on a short intermediate frame. Only a
		// status word can be returned, just as on the form without Le.
		cmd.HasLe, cmd.Le = false, -1
	}
	continuationLimit := p.MaxResponse
	if p.MaxContinuationResponse != 0 {
		continuationLimit = p.MaxContinuationResponse
	}
	cmd, reply, joined, err := c.framing.Prepare(cmd, route.Chain, p.MaxCommand, continuationLimit)
	if err != nil {
		return nil, c.unmodeled(&e, ReasonFraming)
	}
	if cmd.Chain {
		if !joined {
			c.chainPIN = route.HoldPIN && pinFresh
		}
	} else {
		if joined {
			pinFresh = c.chainPIN
		}
		c.chainPIN = false
	}
	if reply != nil {
		if cmd.Chain {
			c.boundary(&d.session, driver.BoundaryChain, cmd)
		} else {
			c.boundary(&d.session, driver.BoundaryContinuation, cmd)
		}
		e.SW = binary.BigEndian.Uint16(reply[len(reply)-2:])
		return reply, nil
	}

	before := d.snapshot.Current
	// Driver handlers copy on write so staged exchanges share unchanged
	// snapshot payloads.
	next := before
	boundary := d.session
	c.boundary(&boundary, driver.BoundaryCommand, cmd)
	session := boundary
	challenge := slices.Clone(c.challenge)
	exchange := driver.Exchange{
		Profile: p, State: &next, Session: &session, Challenge: &challenge,
		Serial: d.snapshot.Identity.Serial, AttestationAlgorithm: d.snapshot.Identity.AttestationAlgorithm,
		Command: cmd, PINFresh: pinFresh,
		Joined: joined, ConnectionState: c.connectionState,
		Touch: d.touch.authorize,
	}
	if route.Run == nil {
		return nil, c.unmodeled(&e, ReasonUnmodeled)
	}
	out, err := route.Run(&exchange)
	if errors.Is(err, driver.ErrUnmodeled) {
		return nil, c.unmodeled(&e, ReasonUnmodeled)
	}
	if err != nil || out.SW == 0 {
		return nil, c.unmodeled(&e, ReasonDispatch)
	}
	e.Selector = out.Selector
	if out.Drop {
		c.damage()
		return nil, ErrTransport
	}
	firstResponseLimit := p.MaxResponse
	if out.FirstResponseLimit != 0 {
		firstResponseLimit = out.FirstResponseLimit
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
			if err := driver.Validate(p, d.driver, next); err != nil {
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
		c.connectionState = exchange.ConnectionState
		if out.ClearTouch {
			d.touch.clear()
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
	c.dev.session.PINFresh = false
	c.damage()
	return ErrUnmodeled
}

type notTransmitted struct{ cause error }

func (e notTransmitted) Error() string { return e.cause.Error() }

func (e notTransmitted) Is(target error) bool {
	return target == iso7816.ErrNotTransmitted || errors.Is(e.cause, target)
}
