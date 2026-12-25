package sim_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func TestUnmodeledAPDUEventHeaderAndReason(t *testing.T) {
	for _, tc := range []struct {
		name   string
		frame  []byte
		header *sim.APDUHeader
		reason sim.EventReason
	}{
		{"short header", []byte{0, 0x20, 0}, nil, sim.ReasonMalformedAPDU},
		{"malformed length", []byte{0, 0x20, 0, 0x80, 8, 'a'}, &sim.APDUHeader{INS: 0x20, P2: 0x80}, sim.ReasonMalformedAPDU},
		{"secure messaging", []byte{0x0c, 0x20, 0, 0x80}, &sim.APDUHeader{CLA: 0x0c, INS: 0x20, P2: 0x80}, sim.ReasonUnsupportedAPDU},
		{"missing continuation", []byte{0, 0xc0, 0, 0, 0}, &sim.APDUHeader{INS: 0xc0}, sim.ReasonFraming},
		{"unknown instruction", []byte{0, 0xe1, 0x12, 0x34}, &sim.APDUHeader{INS: 0xe1, P1: 0x12, P2: 0x34}, sim.ReasonUnmodeled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, _ := createCard(t, store.NewMemory(), "neo-public@1")
			conn, _ := selectedCard(t, d)
			reply, err := conn.Transmit(tc.frame)
			if reply != nil || !errors.Is(err, sim.ErrUnmodeled) || errors.Is(err, iso7816.ErrNotTransmitted) {
				t.Fatalf("unmodeled APDU returned %X, %v", reply, err)
			}
			events := d.Events()
			event := events[len(events)-1]
			if event.Kind != "unmodeled" || event.Reason != tc.reason || event.SW != 0 || event.Fault != "" {
				t.Fatalf("unexpected diagnostic: %+v", event)
			}
			if tc.header == nil {
				if event.Header != nil {
					t.Fatalf("incomplete header was recorded: %+v", event.Header)
				}
			} else {
				if event.Header == nil || *event.Header != *tc.header {
					t.Fatalf("header = %+v, want %+v", event.Header, tc.header)
				}
				*event.Header = sim.APDUHeader{}
				if events := d.Events(); *events[len(events)-1].Header != *tc.header {
					t.Fatal("editing a returned header changed the event log")
				}
			}
			if problems := d.Problems(); !errors.Is(problems, sim.ErrUnmodeled) || problems.Error() != "sim: command is not modeled: 1 frame(s)" {
				t.Fatalf("unexpected problem report: %v", problems)
			}
		})
	}
}

func TestAPDUEventsDoNotExposeCredentialPayloads(t *testing.T) {
	d, _ := createCard(t, store.NewMemory(), "neo-public@1")
	conn, _ := selectedCard(t, d)
	const marker = "P4ssC0de"
	cmd := iso7816.Command{Ins: 0x20, P2: 0x80, Data: []byte(marker), Le: -1}
	if _, err := conn.Transmit(cmd.Bytes()); err != nil {
		t.Fatal(err)
	}
	// Preserve the header but make the credential presentation too short for Lc.
	malformed := cmd.Bytes()
	malformed[4]++
	if _, err := conn.Transmit(malformed); !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatalf("malformed VERIFY: %v", err)
	}
	encoded, err := json.Marshal(d.Events())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(marker)) || bytes.Contains(encoded, []byte(base64.StdEncoding.EncodeToString([]byte(marker)))) ||
		bytes.Contains(encoded, []byte("invalid APDU length")) {
		t.Fatal("event log exposed APDU data or an internal parsing error")
	}
}
