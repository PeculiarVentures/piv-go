// Package sim provides experimental offline PIV cards backed by a repository.
package sim

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/vendors"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/simdiag"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

var (
	ErrBusy               = store.ErrBusy
	ErrClosed             = store.ErrClosed
	ErrRemoved            = errors.New("sim: card was removed")
	ErrUnusable           = errors.New("sim: connection is unusable")
	ErrTransport          = errors.New("sim: transport exchange failed")
	ErrNoTransaction      = errors.New("sim: no transaction to end")
	ErrModelMismatch      = errors.New("sim: unexpected card model")
	ErrInvalidFault       = errors.New("sim: invalid fault")
	ErrUnusedFaults       = errors.New("sim: planned faults were not used")
	ErrDurabilityDegraded = errors.New("sim: snapshot durability degraded")
)

// ErrUnmodeled indicates that the simulator does not model an APDU exchange.
var ErrUnmodeled = errors.New("sim: command is not modeled")

// ErrRepositoryIO identifies repository failures without a more specific
// public classification. The underlying diagnostics are kept private.
var ErrRepositoryIO = errors.New("sim: repository I/O failure")

// Info is a copy of the public metadata and diagnostic counters of a card.
type Info struct {
	ID                 string             `json:"id"`
	Model              string             `json:"model"`
	AdapterKey         string             `json:"adapterKey"`
	ReaderName         string             `json:"readerName"`
	ReaderID           string             `json:"readerID"`
	Serial             uint32             `json:"serial"`
	ATR                []byte             `json:"atr"`
	Revision           uint64             `json:"revision"`
	Counters           map[string]Counter `json:"counters"`
	DurabilityDegraded bool               `json:"durabilityDegraded"`
	DroppedEvents      uint64             `json:"droppedEvents"`
}

type options struct {
	expectedModel string
	touchHandler  func(TouchRequest) bool
	clock         func() time.Time
}

// Option configures the simulator before it opens a card.
type Option func(*options)

// WithExpectedModel rejects a card from a different model.
func WithExpectedModel(id string) Option {
	return func(opts *options) { opts.expectedModel = id }
}

func checkOptions(p profile.Profile, opts []Option) (options, error) {
	cfg := options{clock: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.expectedModel != "" && cfg.expectedModel != p.ID {
		return cfg, ErrModelMismatch
	}
	return cfg, nil
}

// Device owns one exclusive lease and the volatile session of a virtual card.
type Device struct {
	gate        chan struct{}
	lease       store.Lease
	id          string
	profile     profile.Profile
	driver      driver.Driver
	snapshot    state.Snapshot
	revision    uint64
	readerName  string
	session     driver.Session
	active      *Conn
	connections uint64
	stopped     error
	closeErr    error
	touch       touchState

	events             eventLog
	faults             []pendingFault
	unmodeled          uint64
	durabilityDegraded bool
}

func (*Device) String() string   { return "sim.Device" }
func (*Device) GoString() string { return "sim.Device" }

// Create validates and publishes a new virtual card. Nil creds uses the model’s
// factory test credentials.
func Create(ctx context.Context, repo store.Repository, id string, spec Spec, creds *Credentials, opts ...Option) (*Device, error) {
	p, impl, err := resolveModel(spec.Model)
	if err != nil {
		return nil, err
	}
	cfg, err := checkOptions(p, opts)
	if err != nil {
		return nil, err
	}
	if spec.AttestationAlgorithm != 0 && !slices.Contains(p.AttestationAlgorithms, spec.AttestationAlgorithm) {
		return nil, errors.New("sim: model does not support the requested attestation algorithm")
	}
	initial, err := initialState(ctx, p, impl, spec, creds)
	if err != nil {
		return nil, err
	}
	identity := newIdentity(spec.Serial)
	identity.AttestationAlgorithm = spec.AttestationAlgorithm
	s := state.Snapshot{
		Version: state.Version, Model: p.ID, Identity: identity,
		Initial: initial, Current: initial.Clone(),
	}
	data, err := s.Encode()
	if errors.Is(err, state.ErrSnapshotTooLarge) {
		return nil, errors.New("sim: encoded card specification exceeds the snapshot size limit")
	}
	if err != nil {
		return nil, err
	}
	lease, publication, err := repo.Create(ctx, id, data)
	if err != nil {
		return nil, repositoryError("create card", err)
	}
	d := newDevice(lease, p, impl, s, 1)
	d.touch.configure(cfg)
	d.notePublication(publication, Event{RevisionAfter: 1})
	return d, nil
}

// Open acquires an existing card and validates its snapshot against the built-in model.
func Open(ctx context.Context, repo store.Repository, id string, opts ...Option) (*Device, error) {
	lease, err := repo.Open(ctx, id)
	if err != nil {
		return nil, snapshotOpenError(repositoryError("open card", err))
	}
	d, err := loadDevice(lease, opts)
	if err != nil {
		return nil, errors.Join(snapshotOpenError(err), repositoryError("close lease", lease.Close()))
	}
	return d, nil
}

func loadDevice(lease store.Lease, opts []Option) (*Device, error) {
	revision, data, err := lease.Load()
	if err != nil {
		return nil, repositoryError("load snapshot", err)
	}
	if revision == 0 {
		return nil, fmt.Errorf("%w: invalid revision", store.ErrCorrupt)
	}
	s, p, impl, err := state.Decode(data, vendors.Lookup)
	if err != nil {
		return nil, err
	}
	cfg, err := checkOptions(p, opts)
	if err != nil {
		return nil, err
	}
	d := newDevice(lease, p, impl, s, revision)
	d.touch.configure(cfg)
	return d, nil
}

func snapshotOpenError(err error) error {
	if _, hint := simdiag.Describe(err); hint != "" {
		// Open passes simulator errors or repository errors sanitized by repositoryError.
		return fmt.Errorf("%w (%s)", err, hint)
	}
	return err
}

func newDevice(lease store.Lease, p profile.Profile, impl driver.Driver, s state.Snapshot, revision uint64) *Device {
	id := lease.ID()
	return &Device{
		gate: make(chan struct{}, 1), lease: lease, id: id, profile: p, driver: impl, snapshot: s, revision: revision,
		readerName: fmt.Sprintf("%s [%s:%s]", p.ReaderName, id, s.Identity.ReaderID),
		session:    driver.NewSession(p),
		events:     eventLog{entries: make([]Event, 256)},
	}
}

func newIdentity(serial uint32) state.Identity {
	var readerID [16]byte
	var generated [4]byte
	_, _ = rand.Read(readerID[:])
	for serial == 0 {
		_, _ = rand.Read(generated[:])
		serial = binary.BigEndian.Uint32(generated[:])
	}
	return state.Identity{ReaderID: hex.EncodeToString(readerID[:]), Serial: serial}
}

func (d *Device) lock()   { d.gate <- struct{}{} }
func (d *Device) unlock() { <-d.gate }

// Connect acquires the card's single virtual connection.
func (d *Device) Connect() (*Conn, error) {
	d.lock()
	defer d.unlock()
	if d.stopped != nil {
		return nil, d.stopped
	}
	if d.active != nil {
		return nil, ErrBusy
	}
	d.connections++
	conn := &Conn{dev: d, number: d.connections}
	d.active = conn
	if !reflect.DeepEqual(d.session, driver.NewSession(d.profile)) {
		d.events.append(Event{Kind: "session-carried", Connection: conn.number, RevisionBefore: d.revision, RevisionAfter: d.revision})
	}
	return conn, nil
}

// Info returns a snapshot of the card's public information.
func (d *Device) Info() Info {
	d.lock()
	defer d.unlock()
	s := d.snapshot
	return Info{
		ID: d.id, Model: d.profile.ID, AdapterKey: d.profile.AdapterKey,
		ReaderName: d.readerName, ReaderID: s.Identity.ReaderID, Serial: s.Identity.Serial,
		ATR: slices.Clone(d.profile.ATR), Revision: d.revision, Counters: counters(s.Current),
		DurabilityDegraded: d.durabilityDegraded, DroppedEvents: d.events.dropped(),
	}
}

// Events returns the retained diagnostic events, from oldest to newest.
func (d *Device) Events() []Event {
	d.lock()
	defer d.unlock()
	return d.events.copy()
}

// Problems reports model gaps, unused faults, and durability issues.
func (d *Device) Problems() error {
	d.lock()
	defer d.unlock()
	return d.problems()
}

// InjectFault adds a one-shot fault to the device's test plan.
func (d *Device) InjectFault(fault Fault) error {
	if err := validateFault(fault); err != nil {
		return err
	}
	d.lock()
	defer d.unlock()
	if d.stopped != nil {
		return d.stopped
	}
	d.faults = append(d.faults, pendingFault{fault: fault, remaining: fault.Occurrence})
	return nil
}

// Reinsert retires the current connection and starts a fresh card session.
func (d *Device) Reinsert() error {
	d.lock()
	defer d.unlock()
	if d.stopped != nil {
		return d.stopped
	}
	d.resetSession()
	d.events.append(Event{Kind: "reinsert", RevisionBefore: d.revision, RevisionAfter: d.revision})
	return nil
}

func (d *Device) resetSession() {
	if d.active != nil {
		d.active.retire(ErrRemoved, driver.BoundaryReset)
	} else {
		d.driver.Boundary(d.profile, &d.session, driver.Boundary{Kind: driver.BoundaryReset})
	}
	d.session = driver.NewSession(d.profile)
	d.touch.clear()
}

// RestoreInitial publishes the initial state and resets the session. The device
// must have no active connection.
func (d *Device) RestoreInitial() error {
	d.lock()
	defer d.unlock()
	if d.stopped != nil {
		return d.stopped
	}
	if d.active != nil {
		return ErrBusy
	}
	previous := d.snapshot.Current
	next := d.snapshot.Initial.Clone()
	e := Event{Kind: "restore", RevisionBefore: d.revision, RevisionAfter: d.revision}
	publication, err := d.commit(next)
	if err != nil {
		e.Fault = d.commitFailure(err)
		d.events.append(e)
		return err
	}
	d.resetSession()
	e.RevisionAfter = d.revision
	e.CounterChanges = changedCounters(previous, next)
	d.events.append(e)
	d.notePublication(publication, e)
	return nil
}

func (d *Device) commit(next profile.State) (store.Publication, error) {
	revision, publication, err := d.publish(next)
	if err != nil {
		return store.Publication{}, err
	}
	d.snapshot.Current = next
	d.revision = revision
	return publication, nil
}

func (d *Device) publish(next profile.State) (uint64, store.Publication, error) {
	s := d.snapshot
	s.Current = next
	data, err := s.Encode()
	if err != nil {
		return 0, store.Publication{}, err
	}
	revision, publication, err := d.lease.Commit(d.revision, data)
	return revision, publication, repositoryError("commit snapshot", err)
}

func (d *Device) commitFailure(err error) FaultPoint {
	if errors.Is(err, store.ErrCommitUnknown) {
		d.stop(store.ErrCommitUnknown)
		return FaultCommitUnknown
	}
	return FaultAbortBeforeCommit
}

func (d *Device) notePublication(publication store.Publication, e Event) {
	if publication.DurabilityDegraded {
		d.durabilityDegraded = true
		e.Kind = "durability-degraded"
		e.SW, e.Fault, e.CounterChanges = 0, "", nil
		d.events.append(e)
	}
}

// Close retires the connection and releases the card lease. Concurrent
// exchanges complete before the lease is released.
func (d *Device) Close() error {
	d.lock()
	defer d.unlock()
	d.stop(ErrClosed)
	return d.closeErr
}

func (d *Device) stop(cause error) {
	if d.stopped != nil {
		return
	}
	d.stopped = cause
	d.touch.clear()
	if d.active != nil {
		d.active.retire(cause, driver.BoundaryDamage)
	}
	d.closeErr = repositoryError("close lease", d.lease.Close())
	d.lease = nil
}

type repositoryFailure struct {
	detail string
	cause  error
}

func (e repositoryFailure) Error() string    { return e.detail }
func (e repositoryFailure) GoString() string { return e.detail }

func (e repositoryFailure) Is(target error) bool {
	return target != iso7816.ErrNotTransmitted && errors.Is(e.cause, target)
}

// A custom repository may attach snapshot contents to an error. Preserve
// error identity without formatting arbitrary repository diagnostics.
func repositoryError(action string, err error) error {
	if err == nil {
		return nil
	}
	detail := "sim: " + action + " failed"
	for _, kind := range []error{
		store.ErrInvalidID, store.ErrExists, store.ErrNotFound, store.ErrBusy,
		store.ErrClosed, store.ErrConflict, store.ErrCorrupt, store.ErrUnsupportedVersion,
		store.ErrUnsafeStorage, store.ErrUnsupportedPlatform, store.ErrCommitUnknown,
		context.Canceled, context.DeadlineExceeded,
	} {
		if errors.Is(err, kind) {
			return repositoryFailure{detail + ": " + kind.Error(), err}
		}
	}
	return repositoryFailure{detail, errors.Join(ErrRepositoryIO, err)}
}
