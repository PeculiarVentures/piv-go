package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	q "github.com/PeculiarVentures/piv-go/internal/qualification"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// The card is held exclusively. Only the runner can open or replace it.
type transport struct {
	piv.Card
	r                  *runner
	transaction, frame uint64
	writeChain         bool
	identified         bool
	responseLength     int
}

func (t *transport) DirectAPDUResponses(transport any) bool {
	direct, ok := t.Card.(piv.DirectAPDUCard)
	return transport == t && ok && direct.DirectAPDUResponses(t.Card)
}
func (t *transport) Begin() error {
	t.transaction++
	if err := t.Card.Begin(); err != nil {
		return t.r.stop(q.ErrTransport)
	}
	return nil
}
func (t *transport) End() error {
	if err := t.Card.End(); err != nil {
		return t.r.stop(q.ErrTransport)
	}
	return nil
}

func selector(data []byte) uint {
	tlv, _, err := iso7816.ParseTLV(data)
	if err != nil || tlv.Tag != 0x5c || len(tlv.Value) > 3 {
		return 0
	}
	var id uint
	for _, b := range tlv.Value {
		id = id<<8 | uint(b)
	}
	return id
}

func (t *transport) allowed(c *iso7816.Command) bool {
	r := t.r
	if c.Cla != 0 && c.Cla != 0x10 {
		return false
	}
	if t.writeChain && c.Ins != 0xdb {
		return false
	}
	switch c.Ins {
	case 0xa4, 0x1d, 0x03, 0xf7, 0xfd, 0xf8, 0xcb, 0xc0:
		return c.Cla == 0
	}
	if !r.active || !t.identified || r.serial == 0 || r.stage == "S0" {
		return false
	}
	slot := piv.Slot(c.P2)
	switch c.Ins {
	case 0x20:
		return c.P2 == 0x80 && c.P1 == 0
	case 0x87:
		return c.P2 == 0x9b || r.selected(slot)
	case 0xf9:
		return r.selected(piv.Slot(c.P1))
	case 0x47, 0xfe:
		return r.selected(slot) && slot == r.mutation && r.owned[slot] == nil
	case 0xf6:
		if c.P1 == 0xff {
			return r.selected(slot) && r.owned[slot] != nil
		}
		return r.stage == "MOVE" && (slot == 0 || r.selected(slot) && r.owned[slot] != nil) && (c.P1 == 0 || r.selected(piv.Slot(c.P1)))
	case 0xdb:
		if c.P1 != 0x3f || c.P2 != 0xff {
			return false
		}
		if !t.writeChain {
			tag := selector(c.Data)
			// The managed SDK clears the certificate before a key mutation.
			// Only the exact empty object for the freshly inspected slot is valid.
			if r.mutation != 0 {
				target, err := piv.ObjectIDForSlot(r.mutation)
				return err == nil && c.Cla == 0 && bytes.Equal(c.Data, append(iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(target)), 0x53, 0))
			}
			cert, _ := piv.ObjectIDForSlot(r.primary)
			if !((r.stage == "S1" || r.stage == "S6") && tag == cert && r.owned[r.primary] != nil || r.stage == "S3" && tag == piv.ObjectCHUID) {
				return false
			}
		}
		t.writeChain = c.Cla == 0x10
		return true
	case 0x24:
		return r.stage == "S6" && r.opt.confirmReset && c.P2 == 0x81 && bytes.Equal(c.Data, []byte("1234567812345678"))
	case 0xfa:
		return r.stage == "S6" && r.opt.confirmReset && len(c.Data) == 0 && (c.P1 == 4 && c.P2 == 5 || c.P1 == 7 && c.P2 == 8)
	case 0xfb:
		return r.stage == "S6" && r.opt.confirmReset && c.P1 == 0 && c.P2 == 0 && len(c.Data) == 0
	case 0x2c:
		return r.stage == "S6" && r.opt.confirmReset && c.P1 == 0 && c.P2 == 0x80 && bytes.Equal(c.Data, bytes.Repeat([]byte{0xff}, 16))
	}
	return false
}

func (t *transport) Transmit(raw []byte) ([]byte, error) {
	r := t.r
	if r.stopped != nil {
		return nil, errors.Join(iso7816.ErrNotTransmitted, r.stopped)
	}
	if err := r.ctx.Err(); err != nil {
		return nil, errors.Join(iso7816.ErrNotTransmitted, r.stop(err))
	}
	c, err := iso7816.ParseCommand(raw)
	if err != nil || !t.allowed(c) {
		_ = r.emit("blocked", struct{}{})
		return nil, errors.Join(iso7816.ErrNotTransmitted, r.stop(errPolicy))
	}
	defer clear(c.Data)
	t.frame++
	frame := &q.Frame{Header: fmt.Sprintf("%X", raw[:4]), Lc: len(c.Data), Le: c.Le, Extended: len(raw) > 5 && raw[4] == 0, Chained: c.Cla == 0x10, Continuation: c.Ins == 0xc0}
	switch c.Ins {
	case 0xa4:
		switch fmt.Sprintf("%X", c.Data) {
		case "A000000308", "A000000308000010000100", "A000000527", "A0000005272001", "A000000527471117", "A000000000":
			frame.SelectAPDU = fmt.Sprintf("%X", raw)
		}
	case 0xcb:
		frame.Tag = fmt.Sprintf("%X", selector(c.Data))
	case 0x47, 0xfe:
		r.pending[piv.Slot(c.P2)] = true
	case 0x87:
		if c.P2 == 0x9b && bytes.Equal(c.Data, []byte{0x7c, 2, 0x81, 0}) {
			r.current.MGM++
		}
	}
	event := q.Exchange{Connection: r.connection, Transaction: t.transaction, Frame: t.frame, Phase: r.phase, Kind: "command", APDU: frame, Result: "response"}
	r.lastSW = 0
	response, err := t.Card.Transmit(raw)
	frame.ResponseLen = len(response)
	t.responseLength = len(response)
	if err != nil || len(response) < 2 {
		event.Result = "transport-error"
		if errors.Is(err, sim.ErrUnmodeled) {
			event.Result = "unmodeled"
		}
	} else {
		r.lastSW = binary.BigEndian.Uint16(response[len(response)-2:])
		frame.SW = fmt.Sprintf("%04X", r.lastSW)
	}
	if traceErr := r.emit("apdu", event); traceErr != nil {
		return nil, traceErr
	}
	if err != nil || len(response) < 2 {
		if errors.Is(err, sim.ErrUnmodeled) {
			return nil, r.stop(sim.ErrUnmodeled)
		}
		return nil, r.stop(q.ErrTransport)
	}
	// Never try a credential again after a rejection. The reset suite alone
	// submits the fixed blocking values required by the SDK reset sequence.
	if (c.Ins == 0x20 && len(c.Data) > 0 && !(r.stage == "S6" && bytes.Equal(c.Data, bytes.Repeat([]byte{0xff}, 8))) ||
		c.Ins == 0x87 && c.P2 == 0x9b) && r.lastSW != 0x9000 {
		r.stop(errCredential)
	}
	return response, nil
}
