package simtest_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/simtest"
)

func TestNewAndConnect(t *testing.T) {
	const serial = 12345678
	card := simtest.New(t, sim.Spec{Model: "yubikey-5c-nfc-5.7.4", Serial: serial})
	conn, client := simtest.Connect(t, card)
	if card.Info().Serial != serial {
		t.Fatal("card serial differs from Spec")
	}
	kit, err := sim.FactoryCredentials(card.Info().Model)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatalf("verify factory PIN on selected card: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	simtest.Connect(t, card)
}

func TestNewReportsProblemsDuringCleanup(t *testing.T) {
	tb := &cleanupReporter{TB: t}
	card := simtest.New(tb, sim.Spec{Model: "yubikey-neo-3.4.9"})
	conn, _ := simtest.Connect(tb, card)
	if _, err := conn.Transmit([]byte{0, 0xe1, 0, 0}); !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatalf("unmodeled command = %v", err)
	}
	fault := sim.Fault{Class: sim.CommandVerify, Point: sim.FaultRejectBefore, Occurrence: 1}
	if err := card.InjectFault(fault); err != nil {
		t.Fatal(err)
	}
	for _, cleanup := range slices.Backward(tb.cleanups) {
		cleanup()
	}
	if !errors.Is(tb.reported, sim.ErrUnmodeled) || !errors.Is(tb.reported, sim.ErrUnusedFaults) {
		t.Fatalf("cleanup reported %v, want unmodeled command and unused fault", tb.reported)
	}
	if _, err := card.Connect(); !errors.Is(err, sim.ErrClosed) {
		t.Fatalf("connect after cleanup = %v, want closed device", err)
	}
}

type cleanupReporter struct {
	testing.TB
	cleanups []func()
	reported error
}

func (r *cleanupReporter) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }

func (r *cleanupReporter) Error(args ...any) {
	for _, arg := range args {
		err, ok := arg.(error)
		if !ok {
			err = fmt.Errorf("%v", arg)
		}
		r.reported = errors.Join(r.reported, err)
	}
}
