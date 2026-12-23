// Package engine provides connection-local APDU framing for the simulator.
package engine

import (
	"encoding/binary"
	"errors"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
)

// ErrFraming marks a command whose encoding or sequence the profile cannot
// process.
var ErrFraming = errors.New("unsupported APDU framing")

const (
	putData     = 0xDB
	getResponse = 0xC0
	success     = 0x9000
)

// Framing is the input chain and response continuation of a single connection.
type Framing struct {
	chain        *apdu.Command
	remainder    []byte
	finalSW      uint16
	saturateHint bool
}

// Prepare consumes one frame. A non-nil reply completes the frame without
// dispatching a command to the application.
func (f *Framing) Prepare(cmd apdu.Command, allowChain bool, maxCommand, continuationLimit int) (apdu.Command, []byte, error) {
	if cmd.INS == getResponse {
		f.chain = nil
		if cmd.CLA != 0 || cmd.P1 != 0 || cmd.P2 != 0 || len(cmd.Data) != 0 || !cmd.HasLe || cmd.Extended || len(f.remainder) == 0 {
			f.remainder = nil
			return cmd, nil, ErrFraming
		}
		return cmd, f.take(min(cmd.Le, continuationLimit)), nil
	}
	f.remainder = nil

	canChain := allowChain && cmd.INS == putData && cmd.P1 == 0x3F && cmd.P2 == 0xFF && cmd.CLA&^0x10 == 0
	if f.chain != nil && (!canChain || f.chain.Extended != cmd.Extended) {
		f.chain = nil
		// A new independent command starts after abandoning the old chain.
		// A PUT DATA with the same header but another length form is ambiguous.
		if canChain {
			return cmd, nil, ErrFraming
		}
	}
	if len(cmd.Data) > maxCommand || (cmd.Chain && (!canChain || cmd.HasLe || len(cmd.Data) == 0)) {
		f.chain = nil
		return cmd, nil, ErrFraming
	}
	if f.chain != nil {
		chain := f.chain
		if len(cmd.Data) == 0 || len(chain.Data) > maxCommand-len(cmd.Data) {
			f.chain = nil
			return cmd, nil, ErrFraming
		}
		chain.Data = append(chain.Data, cmd.Data...)
		cmd.Data = chain.Data
	}
	if cmd.Chain {
		if f.chain == nil {
			c := cmd
			c.Data = slices.Clone(cmd.Data)
			f.chain = &c
		}
		return cmd, Response(nil, success), nil
	}
	f.chain = nil
	return cmd, nil, nil
}

// Reply frames one application response and saves any remainder for GET RESPONSE.
// The bool is false when a length correction replaces the application result.
func (f *Framing) Reply(cmd apdu.Command, data []byte, sw uint16, lePolicy string, maxResponse int, saturateHint bool) ([]byte, bool, error) {
	limit := maxResponse
	if cmd.HasLe {
		switch lePolicy {
		case "chunk61":
			limit = min(limit, cmd.Le)
		case "strict6C":
			if len(data) != 0 && len(data) != cmd.Le && len(data) <= 256 {
				return Response(nil, 0x6C00|uint16(byte(len(data)))), false, nil
			}
		}
	}
	if len(data) <= limit {
		return Response(data, sw), true, nil
	}
	if cmd.Channel != 0 {
		return nil, false, ErrFraming
	}
	f.remainder = slices.Clone(data)
	f.finalSW = sw
	f.saturateHint = saturateHint
	return f.take(limit), true, nil
}

func (f *Framing) take(limit int) []byte {
	size := min(len(f.remainder), limit)
	data := f.remainder[:size]
	f.remainder = f.remainder[size:]
	if len(f.remainder) == 0 {
		f.remainder = nil
		return Response(data, f.finalSW)
	}
	sw := uint16(0x6100)
	if f.saturateHint {
		sw |= uint16(min(len(f.remainder), 255))
	} else if len(f.remainder) < 256 {
		sw |= uint16(len(f.remainder))
	}
	return Response(data, sw)
}

// Response encodes an APDU response without retaining the application data.
func Response(data []byte, sw uint16) []byte {
	return binary.BigEndian.AppendUint16(slices.Clone(data), sw)
}
