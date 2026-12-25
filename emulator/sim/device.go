// Package sim provides experimental offline PIV cards backed by a repository.
package sim

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

var (
	ErrBusy               = store.ErrBusy
	ErrClosed             = store.ErrClosed
	ErrRemoved            = errors.New("sim: card was removed")
	ErrUnusable           = errors.New("sim: connection is unusable")
	ErrUnmodeled          = errors.New("sim: command is not modeled")
	ErrTransport          = errors.New("sim: transport exchange failed")
	ErrNoTransaction      = errors.New("sim: no transaction to end")
	ErrProfileMismatch    = errors.New("sim: unexpected card profile")
	ErrReaderNotFound     = errors.New("sim: reader not found")
	ErrDuplicateReader    = errors.New("sim: duplicate reader")
	ErrInvalidFault       = errors.New("sim: invalid fault")
	ErrUnusedFaults       = errors.New("sim: planned faults were not used")
	ErrDurabilityDegraded = errors.New("sim: snapshot durability degraded")
)

// ErrRepositoryIO identifies repository failures without a more specific
// public classification. The underlying diagnostics are kept private.
var ErrRepositoryIO = errors.New("sim: repository I/O failure")

// Info is a copy of the public metadata and diagnostic counters of a card.
type Info struct {
	ID                 string             `json:"id"`
	ProfileID          string             `json:"profileID"`
	ImageID            string             `json:"imageID"`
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
	expectedProfile string
}

// Option configures the simulator before it opens a card.
type Option func(*options)

// WithExpectedProfile rejects a card from a different profile.
func WithExpectedProfile(id string) Option {
	return func(opts *options) { opts.expectedProfile = id }
}

func checkOptions(p profile.Profile, opts []Option) error {
	var cfg options
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.expectedProfile != "" && cfg.expectedProfile != p.ID {
		return ErrProfileMismatch
	}
	return nil
}

// Device owns one exclusive lease and the volatile session of a virtual card.
type Device struct {
	gate        chan struct{}
	lease       store.Lease
	id          string
	profile     profile.Profile
	snapshot    state.Snapshot
	revision    uint64
	readerName  string
	session     cardSession
	active      *Conn
	connections uint64
	stopped     error
	closeErr    error

	events             eventLog
	faults             []pendingFault
	unmodeled          uint64
	durabilityDegraded bool
}

func (*Device) String() string   { return "sim.Device" }
func (*Device) GoString() string { return "sim.Device" }

// Create validates and publishes a new virtual card with explicit synthetic credentials.
func Create(ctx context.Context, repo store.Repository, id string, image catalog.ImageSpec, creds *Credentials, opts ...Option) (*Device, error) {
	p, initial, err := profile.Resolve(profile.Spec(image))
	if err != nil {
		return nil, err
	}
	if err := checkOptions(p, opts); err != nil {
		return nil, err
	}
	if err := fillCredentials(p, &initial, creds); err != nil {
		return nil, err
	}
	if err := seedYubiKeySigningFixtures(p, &initial); err != nil {
		return nil, err
	}
	if err := profile.ValidateInitial(p, initial); err != nil {
		return nil, err
	}
	s := state.Snapshot{
		Version: state.Version, ProfileID: p.ID, ImageID: image.ID, Identity: newIdentity(),
		Initial: initial, Current: initial.Clone(),
	}
	data, err := s.Encode()
	if err != nil {
		return nil, err
	}
	lease, publication, err := repo.Create(ctx, id, data)
	if err != nil {
		return nil, repositoryError("create card", err)
	}
	d := newDevice(lease, p, s, 1)
	d.notePublication(publication, Event{RevisionAfter: 1})
	return d, nil
}

// Open acquires an existing card and validates its snapshot against the built-in profile.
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
	s, p, err := state.Decode(data)
	if err != nil {
		return nil, err
	}
	if err := checkOptions(p, opts); err != nil {
		return nil, err
	}
	return newDevice(lease, p, s, revision), nil
}

func snapshotOpenError(err error) error {
	if _, hint := SnapshotDiagnostic(err); hint != "" {
		// Open passes simulator errors or repository errors sanitized by repositoryError.
		return fmt.Errorf("%w (%s)", err, hint)
	}
	return err
}

// SnapshotDiagnostic returns a safe message and recovery hint for snapshot errors.
// It returns empty strings for other failures.
func SnapshotDiagnostic(err error) (message, hint string) {
	const recreate = "recreate the virtual card with piv sim create and a new card ID"
	message, legacy := state.Diagnostic(err)
	switch {
	case errors.Is(err, store.ErrCorrupt):
		if message == "" {
			message = "virtual card snapshot is corrupt or invalid"
		}
		return message, recreate
	case errors.Is(err, store.ErrUnsupportedVersion):
		if message == "" {
			message = "virtual card snapshot has an unsupported version"
		}
		if legacy {
			return message, recreate
		}
		return message, "try a compatible or newer piv build, or recreate the virtual card with piv sim create and a new card ID"
	}
	return "", ""
}

func newDevice(lease store.Lease, p profile.Profile, s state.Snapshot, revision uint64) *Device {
	id := lease.ID()
	return &Device{
		gate: make(chan struct{}, 1), lease: lease, id: id, profile: p, snapshot: s, revision: revision,
		readerName: fmt.Sprintf("%s [%s:%s]", p.ReaderName, id, s.Identity.ReaderID),
		session:    newCardSession(p),
		events:     eventLog{entries: make([]Event, 256)},
	}
}

func newIdentity() state.Identity {
	var readerID [16]byte
	var serial [4]byte
	_, _ = rand.Read(readerID[:])
	var n uint32
	for n == 0 {
		_, _ = rand.Read(serial[:])
		n = binary.BigEndian.Uint32(serial[:])
	}
	return state.Identity{ReaderID: hex.EncodeToString(readerID[:]), Serial: n}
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
	if d.session != newCardSession(d.profile) {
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
		ID: d.id, ProfileID: d.profile.ID, ImageID: s.ImageID, AdapterKey: d.profile.AdapterKey,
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
		d.active.retire(ErrRemoved)
	}
	d.session = newCardSession(d.profile)
}

// RestoreImage publishes the initial image and resets the session. The device
// must have no active connection.
func (d *Device) RestoreImage() error {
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
	if d.active != nil {
		d.active.retire(cause)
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
