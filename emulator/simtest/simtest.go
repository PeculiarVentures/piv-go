// Package simtest provides stateful PIV simulators for tests.
package simtest

import (
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/piv"
)

// New creates an in-memory card with factory credentials. During cleanup it
// reports any simulator problems and closes the card.
func New(t testing.TB, spec sim.Spec) *sim.Device {
	t.Helper()
	device, err := sim.Create(t.Context(), store.NewMemory(), "card", spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := device.Problems(); err != nil {
			t.Error(err)
		}
		if err := device.Close(); err != nil {
			t.Error(err)
		}
	})
	return device
}

// Connect opens a connection, selects PIV, and closes the connection at cleanup.
func Connect(t testing.TB, device *sim.Device) (*sim.Conn, *piv.Client) {
	t.Helper()
	conn, err := device.Connect()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	client := piv.NewClient(conn)
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	return conn, client
}
