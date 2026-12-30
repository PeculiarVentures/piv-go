package main

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	q "github.com/PeculiarVentures/piv-go/internal/qualification"
	"github.com/PeculiarVentures/piv-go/piv"
)

var (
	errRejected   = errors.New("operation rejected by card")
	errUncertain  = errors.New("unable to establish card state")
	errTrace      = errors.New("cannot persist evidence")
	errIdentity   = errors.New("card identity or firmware did not match")
	errPolicy     = errors.New("command outside the selected qualification scope")
	errOccupied   = errors.New("slot is occupied or not proven empty")
	errCredential = errors.New("credential rejected or unavailable")
)

type runner struct {
	inventoryVerified bool
	planning          bool
	plan              []q.Row
	wire              *transport
	opt               options
	ctx               context.Context
	out               io.Writer
	bundle            *q.Bundle
	rows              []q.Row
	current           *q.Row
	phase             string
	stage             string
	client            *piv.Client
	card              piv.Card
	device            *sim.Device
	reader            *q.Reader
	physical          bool
	clock             time.Time
	serial            uint32
	connection        uint64
	primary, retired  piv.Slot
	pin               string
	mgm               []byte
	mgmAlg            byte
	owned             map[piv.Slot]crypto.PublicKey
	pending           map[piv.Slot]bool
	lastSW            uint16
	stopped           error
	active            bool
	mutation          piv.Slot
	provideTouch      bool
	probeObject       bool
}

func newRunner(ctx context.Context, opt options, out io.Writer, b *q.Bundle) *runner {
	return &runner{ctx: ctx, opt: opt, stage: opt.stage, out: out, bundle: b, primary: opt.primary, retired: opt.retired, physical: opt.reader != "", clock: time.Now(), owned: make(map[piv.Slot]crypto.PublicKey), pending: make(map[piv.Slot]bool)}
}

func (r *runner) start() error {
	if r.physical {
		var err error
		r.reader, err = q.OpenReader(r.opt.reader)
		if err != nil {
			return err
		}
	} else {
		model := r.opt.model()
		kit, err := sim.FactoryCredentials(model)
		if err != nil {
			return err
		}
		r.mgm = kit.MGM()
		r.pin = kit.PIN()
		r.device, err = sim.Create(r.ctx, store.NewMemory(), "qualification", sim.Spec{Model: model}, kit, sim.WithClock(func() time.Time { return r.clock }),
			sim.WithTouchHandler(func(sim.TouchRequest) bool {
				provided := r.provideTouch
				r.provideTouch = false
				return provided
			}))
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) source() q.Backend {
	if !r.physical {
		return q.Backend{Name: "sim", Model: r.opt.model()}
	}
	if r.reader == nil {
		return q.Backend{Name: "pcsc"}
	}
	info := r.reader.Info
	if r.inventoryVerified {
		info.Model = r.opt.model()
	}
	return info
}

func (r *runner) disconnect(reset bool) error {
	if r.card == nil {
		return nil
	}
	card := r.card
	r.client, r.card, r.wire = nil, nil, nil
	if reset && r.physical {
		if c, ok := card.(interface{ ResetClose() error }); ok {
			return c.ResetClose()
		}
		return errors.Join(errPolicy, card.Close())
	}
	if err := card.Close(); err != nil {
		return err
	}
	if reset {
		return r.device.Reinsert()
	}
	return nil
}

func (r *runner) close() error {
	clear(r.mgm)
	r.pin = ""
	err := r.disconnect(r.physical && r.active)
	if r.reader != nil {
		err = errors.Join(err, r.reader.Close())
	}
	if r.device != nil {
		err = errors.Join(err, r.device.Close())
	}
	return err
}

// Re-establish the same device on each fresh connection. Do not select other
// applets here: several probes deliberately test the session across reconnects.
func (r *runner) reconnect(reset bool) error {
	if err := r.connect(reset); err != nil {
		return err
	}
	return r.identifyConnection()
}

// A fresh SELECT probe must be the first APDU. The transport admits only
// read-only commands until the connection has been identified.
func (r *runner) connect(reset bool) error {
	if r.stopped != nil {
		return r.stopped
	}
	if err := r.disconnect(reset); err != nil {
		return r.stop(q.ErrTransport)
	}
	var err error
	if r.physical {
		r.card, err = r.reader.Connect()
	} else {
		r.card, err = r.device.Connect()
	}
	if err != nil {
		return r.stop(q.ErrTransport)
	}
	r.connection++
	wire := &transport{Card: r.card, r: r}
	if !wire.DirectAPDUResponses(wire) {
		return r.stop(errIdentity)
	}
	r.wire = wire
	r.client = piv.NewClient(wire)
	return r.observe("connection", map[string]any{"number": r.connection, "reset": reset})
}

func (r *runner) identifyConnection() error {
	if err := r.client.Select(); err != nil {
		return r.stop(errIdentity)
	}
	serial, err := r.identity()
	if err != nil || (r.serial != 0 && serial != r.serial) || (r.opt.serial != 0 && serial != r.opt.serial) {
		return r.stop(errIdentity)
	}
	r.wire.identified = true
	if r.serial == 0 {
		r.serial = serial
	}
	return nil
}

func (r *runner) stop(err error) error {
	if r.stopped == nil {
		r.stopped = err
	}
	return r.stopped
}

func (r *runner) session() *adapters.Session {
	return adapters.NewSession(r.client, adapters.WithReaderName(r.opt.reader), adapters.WithManagementCredentials(r.mgmAlg, r.mgm))
}

func (r *runner) verify() error {
	if err := r.client.VerifyPIN(r.pin); err != nil {
		return r.stop(errCredential)
	}
	return nil
}

func (r *runner) authenticate() error {
	if err := r.client.AuthenticateManagementKeyWithAlgorithm(r.mgmAlg, r.mgm); err != nil {
		return r.stop(errCredential)
	}
	return nil
}

func (r *runner) touch(prompt string, provide bool) error {
	if !r.physical {
		// A cache hit must not queue a spare touch for the next operation.
		r.provideTouch = provide
		return nil
	}
	instruction := "Do not touch the device"
	if provide {
		instruction = "Touch the device when it flashes"
	}
	_, err := fmt.Fprintf(r.out, "%s. %s.\n", instruction, prompt)
	return err
}

func (r *runner) wait(d time.Duration) error {
	if !r.physical {
		r.clock = r.clock.Add(d)
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-r.ctx.Done():
		return r.ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (r *runner) emit(kind string, data any) error {
	row := r.current
	if row == nil {
		return r.stop(errTrace)
	}
	if err := r.bundle.Emit(q.Event{CaseID: row.ID, Stage: row.Stage, Slot: row.Slot, Algorithm: row.Algorithm, Type: kind, Data: data}); err != nil {
		return r.stop(errTrace)
	}
	return nil
}
func (r *runner) observe(step string, data any) error {
	r.phase = step
	if r.current != nil {
		r.current.Step = step
	}
	return r.emit("observation", map[string]any{"step": step, "observation": data})
}
func (r *runner) artifact(name string, data any) error {
	if err := r.bundle.Artifact(name, data); err != nil {
		return r.stop(errTrace)
	}
	return nil
}

func reason(err error) string {
	if err == nil {
		return ""
	}
	for _, item := range []struct {
		cause error
		code  string
	}{
		{errTrace, "OUTPUT"}, {errIdentity, "IDENTITY"}, {errCredential, "CREDENTIAL"}, {errOccupied, "SLOT_NOT_EMPTY"},
		{errPolicy, "GUARD"}, {errUncertain, "UNVERIFIED"}, {sim.ErrUnmodeled, "UNMODELED"}, {errRejected, "REJECTED"},
		{q.ErrTransport, "TRANSPORT"}, {q.ErrReaderNotFound, "READER"}, {q.ErrPCSCUnavailable, "BACKEND"},
		{context.Canceled, "INTERRUPTED"},
	} {
		if errors.Is(err, item.cause) {
			return item.code
		}
	}
	return "VERIFICATION"
}

func caseIssues(stage, id string) []int {
	switch stage {
	case "S1":
		if id == "short-and-full-aid-selection" {
			return []int{117, 122}
		}
		return []int{117, 107}
	case "S2":
		return []int{117, 98, 110}
	case "S3":
		return []int{117, 127}
	case "S4":
		return []int{117, 93}
	case "S5":
		return []int{117, 102}
	case "MOVE":
		return []int{117, 99}
	case "S6":
		if id == "piv-reset-ca-preservation" {
			return []int{117, 93, 94}
		}
		return []int{117, 96}
	}
	return []int{117}
}

func (r *runner) runCase(id string, slot piv.Slot, alg byte, fn func() error) error {
	if r.stopped != nil {
		return r.stopped
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	row := q.Row{ID: r.stage + "-" + id, Stage: r.stage, Operation: id, Selected: true, Outcome: "NOT_RUN",
		Create: "NA", Metadata: "NA", Public: "NA", Signature: "NA", Agreement: "NA", Certificate: "NA", Cleanup: "NA", Empty: "NA", Neighbors: "NA", Remaining: "NONE"}
	if slot != 0 {
		row.Slot = slot.String()
	}
	if alg != 0 {
		row.Algorithm = algorithmName(alg)
	}
	row.Issues = caseIssues(r.stage, id)
	if r.planning {
		r.plan = append(r.plan, row)
		return nil
	}
	r.current = &row
	r.phase = id
	fmt.Fprintf(r.out, "[%s] %s\n", r.stage, id)
	err := r.emit("case-start", struct{}{})
	if err == nil {
		err = fn()
	}
	if r.stopped != nil {
		err = r.stopped
	}
	if len(r.owned)+len(r.pending) > 0 || r.probeObject {
		row.Remaining = "POSSIBLE"
		if r.probeObject {
			row.Remaining, row.Slot = "POSSIBLE_OBJECT", "5FC102"
		} else if r.stage == "MOVE" {
			row.Slot = r.primary.String() + "/" + r.retired.String()
		}
		if err == nil || errors.Is(err, errRejected) {
			err = errUncertain
		}
	}
	row.Outcome = "PASS"
	if err != nil {
		row.Failure = reason(err)
		row.Outcome = "FAIL"
		if errors.Is(err, errRejected) && r.stopped == nil && row.Remaining == "NONE" {
			row.Outcome = "SKIPPED"
			err = nil
		}
	}
	if emitErr := r.emit("case-end", map[string]any{"outcome": row.Outcome, "failure": row.Failure, "remaining": row.Remaining, "actual_mgm": row.MGM}); emitErr != nil {
		row.Failure, row.Outcome, err = "OUTPUT", "FAIL", emitErr
	}
	r.rows = append(r.rows, row)
	r.current = nil
	return err
}

func algorithmName(alg byte) string {
	switch alg {
	case piv.AlgRSA1024:
		return "rsa1024"
	case piv.AlgRSA2048:
		return "rsa2048"
	case piv.AlgRSA3072:
		return "rsa3072"
	case piv.AlgRSA4096:
		return "rsa4096"
	case piv.AlgECCP256:
		return "p256"
	case piv.AlgECCP384:
		return "p384"
	case piv.AlgEd25519:
		return "ed25519"
	case piv.AlgX25519:
		return "x25519"
	}
	return fmt.Sprintf("%02X", alg)
}

// Some campaigns (MOVE KEY and SET PIN RETRIES) intentionally collect missing
// hardware evidence. Never synthesize a status for an unmodeled simulator APDU.
// Dispose of that simulated connection before checking ownership or continuing.
func (r *runner) skipUnmodeled(err error) error {
	if r.physical || !errors.Is(r.stopped, sim.ErrUnmodeled) || err == nil {
		return err
	}
	r.stopped = nil
	if err := r.reconnect(true); err != nil {
		return err
	}
	if err := r.observe("unmodeled", map[string]bool{"physical_evidence_required": true}); err != nil {
		return err
	}
	return errors.Join(sim.ErrUnmodeled, errRejected)
}
