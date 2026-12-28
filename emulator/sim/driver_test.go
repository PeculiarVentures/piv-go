package sim

import (
	"bytes"
	"crypto"
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const fixtureINS = 0xe1

type fixtureSession struct {
	accepted  int
	completed int
}

type fixtureDriver struct {
	boundaries []driver.BoundaryKind
}

func (*fixtureDriver) Route(_ profile.Profile, _ *driver.Session, cmd apdu.Command) driver.Route {
	route := driver.Route{Class: driver.CommandVendor}
	if cmd.INS == fixtureINS {
		route.Chain, route.ChainLe = true, true
		route.Run = func(x *driver.Exchange) (driver.Reply, error) {
			session, _ := x.Session.Vendor.(fixtureSession)
			session.completed++
			x.Session.Vendor = session
			count, _ := x.ConnectionState.(int)
			x.ConnectionState = count + 1
			x.State.Vendor = []byte("true")
			return driver.Reply{Data: x.Command.Data, SW: driver.SWOK}, nil
		}
	}
	return route
}

func (d *fixtureDriver) Boundary(_ profile.Profile, s *driver.Session, b driver.Boundary) byte {
	d.boundaries = append(d.boundaries, b.Kind)
	if b.Kind == driver.BoundaryCommand {
		session, _ := s.Vendor.(fixtureSession)
		session.accepted++
		s.Vendor = session
	}
	return 0
}

func (*fixtureDriver) NewState(_ profile.Profile, s *profile.State) {
	s.Vendor = []byte("false")
}

func (*fixtureDriver) Provision(profile.Profile, *profile.State, piv.Slot, byte) (crypto.PublicKey, error) {
	return nil, errors.New("fixture driver does not provision keys")
}

func (*fixtureDriver) ValidateState(_ profile.Profile, s profile.State) error {
	if value := string(s.Vendor); value != "true" && value != "false" {
		return errors.New("fixture driver requires a boolean command marker")
	}
	return nil
}

func TestDriverExchangeBoundaries(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	// This model is resolved only by the test and starts with no applet selected.
	impl := &fixtureDriver{}
	p := profile.Common()
	p.ID, p.ReaderName, p.Le = "boundary-fixture", "Fixture reader", "ignore"
	p.Source = profile.Synthetic(profile.SpecRef)
	p.PIN = profile.RetryLimits{Min: 1, Max: 3, Default: 3, BlockedSW: 0x6983, Source: p.Source}
	check(profile.ValidateDefinition(p))
	initial, err := initialState(t.Context(), p, impl, Spec{Model: p.ID}, nil)
	check(err)
	s := state.Snapshot{
		Version: state.Version, Model: p.ID, Identity: newIdentity(1),
		Initial: initial, Current: initial.Clone(),
	}
	data, err := s.Encode()
	check(err)
	lookup := func(id string) (profile.Profile, driver.Driver, bool) {
		return p, impl, id == p.ID
	}
	invalid := s
	invalid.Current.Vendor = []byte("null")
	invalidData, err := invalid.Encode()
	check(err)
	if _, _, _, err := state.Decode(invalidData, lookup); !errors.Is(err, store.ErrCorrupt) {
		t.Fatalf("decode with invalid vendor marker error = %v", err)
	}
	s, resolvedProfile, resolved, err := state.Decode(data, lookup)
	check(err)
	lease, _, err := store.NewMemory().Create(t.Context(), "fixture", data)
	check(err)
	dev := newDevice(lease, resolvedProfile, resolved, s, 1)
	t.Cleanup(func() { check(dev.Close()) })
	conn, err := dev.Connect()
	check(err)

	checkReply := func(cmd, want []byte) {
		t.Helper()
		got, err := conn.Transmit(cmd)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Transmit(%x) = %x, %v; want %x", cmd, got, err, want)
		}
	}
	checkPersisted := func(wantRevision uint64, wantMarker string) {
		t.Helper()
		revision, data, err := lease.Load()
		check(err)
		s, _, _, err := state.Decode(data, lookup)
		check(err)
		if revision != wantRevision || string(s.Current.Vendor) != wantMarker {
			t.Fatalf("persisted revision %d and marker %s, want %d and %s",
				revision, s.Current.Vendor, wantRevision, wantMarker)
		}
	}

	check(conn.Begin())
	check(conn.Begin())
	single := []byte{0, fixtureINS, 0, 0}
	check(dev.InjectFault(Fault{Class: CommandVendor, Occurrence: 1, Point: FaultRejectBefore}))
	if _, err := conn.Transmit(single); !errors.Is(err, ErrTransport) || !errors.Is(err, iso7816.ErrNotTransmitted) {
		t.Fatalf("rejected command error = %v", err)
	}

	// A replacement status retains the accepted-command boundary. The
	// handler's session changes, connection state, and snapshot are staged.
	check(dev.InjectFault(Fault{Class: CommandVendor, Occurrence: 1, Point: FaultReplyStatus, SW: 0x6985}))
	checkReply(single, []byte{0x69, 0x85})
	if got := dev.session.Vendor; got != (fixtureSession{accepted: 1}) {
		t.Fatalf("session after status replacement = %+v", got)
	}
	if conn.connectionState != nil {
		t.Fatalf("status replacement published connection state %v", conn.connectionState)
	}
	checkPersisted(1, "false")

	// The fixture opts into chaining a custom instruction with short Le=00.
	checkReply([]byte{0x10, fixtureINS, 0, 0, 1, 0xa1, 0}, []byte{0x90, 0})
	checkReply([]byte{0, fixtureINS, 0, 0, 1, 0xb2}, []byte{0xa1, 0xb2, 0x90, 0})
	if got := dev.session.Vendor; got != (fixtureSession{accepted: 2, completed: 1}) {
		t.Fatalf("session after chained command = %+v", got)
	}
	if conn.connectionState != 1 {
		t.Fatalf("chained command published connection state %v, want 1", conn.connectionState)
	}
	checkPersisted(2, "true")

	// End faults count both releases. The driver sees the outer release.
	check(dev.InjectFault(Fault{Occurrence: 2, Point: FaultEndFails}))
	check(conn.End())
	if err := conn.End(); !errors.Is(err, ErrTransport) {
		t.Fatalf("outer End error = %v", err)
	}
	check(dev.Reinsert())
	check(dev.RestoreInitial()) // Reset also reaches the driver without an active connection.
	if dev.session.Vendor != nil {
		t.Fatalf("reset carried session %+v", dev.session.Vendor)
	}
	checkPersisted(3, "false")
	check(dev.Problems())

	want := []driver.BoundaryKind{
		driver.BoundaryBegin, driver.BoundaryReject, driver.BoundaryCommand,
		driver.BoundaryChain, driver.BoundaryCommand, driver.BoundaryEnd,
		driver.BoundaryDamage, driver.BoundaryReset, driver.BoundaryReset,
	}
	if !slices.Equal(impl.boundaries, want) {
		t.Fatalf("driver boundaries = %v, want %v", impl.boundaries, want)
	}
}
