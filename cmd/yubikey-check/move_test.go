package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	q "github.com/PeculiarVentures/piv-go/internal/qualification"
	"github.com/PeculiarVentures/piv-go/piv"
)

// This fixture exercises the collection path that the current simulator
// cannot reach. A MOVE to the empty slot swaps the two backing slot addresses.
// The occupied destination rejects the request and retains the two test keys.
// Neither outcome is used as physical evidence.
type moveFixture struct {
	piv.Card
	swap  *bool
	reset func() error
}

func (c *moveFixture) DirectAPDUResponses(card any) bool { return card == c }
func (c *moveFixture) ResetClose() error {
	if err := c.Close(); err != nil {
		return err
	}
	return c.reset()
}
func (c *moveFixture) Transmit(data []byte) ([]byte, error) {
	if len(data) < 4 {
		return nil, errors.New("short APDU")
	}
	if data[1] == 0xf6 && data[2] != 0xff {
		switch {
		case data[2] == 0 || data[3] == 0:
			return []byte{0x6a, 0x86}, nil
		case data[2] == 0x95 && data[3] == 0x9a && !*c.swap:
			*c.swap = true
			return []byte{0x90, 0}, nil
		case data[2] == 0x9a && data[3] == 0x95 && *c.swap:
			return []byte{0x69, 0x85}, nil
		default:
			return nil, errors.New("unexpected move")
		}
	}
	if *c.swap && (data[1] == 0xf7 || data[1] == 0x47 || data[1] == 0xf6) {
		data = bytes.Clone(data)
		switch data[3] {
		case 0x95:
			data[3] = 0x9a
		case 0x9a:
			data[3] = 0x95
		}
	}
	return c.Card.Transmit(data)
}

func TestMoveCaptureIncludesBothSlotsAcrossReconnect(t *testing.T) {
	r := newTestRunner(t, "MOVE")
	var swapped bool
	r.reader = &q.Reader{Close: func() error { return nil }, Connect: func() (piv.Card, error) {
		c, err := r.device.Connect()
		if err != nil {
			return nil, err
		}
		return &moveFixture{Card: c, swap: &swapped, reset: r.device.Reinsert}, nil
	}}
	r.card = &moveFixture{Card: r.card, swap: &swapped, reset: r.device.Reinsert}
	r.physical = true
	if err := r.moveStage(); err != nil {
		t.Fatalf("%v, rows %+v", err, r.rows)
	}
	if !swapped || len(r.owned) > 0 || len(r.pending) > 0 || r.rows[1].Outcome != "PASS" {
		t.Fatalf("unexpected result %+v", r.rows)
	}
	events, err := os.ReadFile(filepath.Join(r.opt.out, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"invalid-destination", "invalid-source", "empty-destination", "occupied-destination"} {
		for _, step := range []string{"before", "after", "reopened"} {
			if bytes.Count(events, []byte(`"step":"`+name+"-"+step+`"`)) != 2 {
				t.Fatalf("missing slot state for %s %s", name, step)
			}
		}
	}
}
