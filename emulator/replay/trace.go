// Package replay provides an experimental strict transport for offline APDU traces.
package replay

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrInvalidTrace = errors.New("replay: invalid trace")
	ErrMismatch     = errors.New("replay: trace mismatch")
	ErrClosed       = errors.New("replay: handle is closed")
	ErrTransport    = errors.New("replay: transport failed")
)

type stepKind uint8

const (
	exchange stepKind = iota
	begin
	end
	reconnect
)

func (k stepKind) String() string {
	return [...]string{"request", "begin", "end", "reconnect"}[k]
}

type faultKind uint8

const (
	noFault faultKind = iota
	notTransmitted
	transport
)

type step struct {
	kind     stepKind
	request  []byte
	response []byte
	fault    faultKind
}

// Script is an immutable trace that can be replayed by independent cursors.
type Script struct {
	steps           []step
	hasTransactions bool
}

// ParseTrace parses APDU exchanges, metadata, and optional lifecycle markers.
func ParseTrace(text string) (*Script, error) {
	script := &Script{}
	var pending []byte
	lines := strings.SplitSeq(text, "\n")
	line := 0
	for raw := range lines {
		line++
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if comment, ok := strings.CutPrefix(raw, "#"); ok {
			key, value, split := strings.Cut(comment, ":")
			if !split || strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
				return nil, invalid(line, len(script.steps)+1, "invalid metadata")
			}
			continue
		}
		fields := strings.Fields(raw)
		stepNumber := len(script.steps) + 1
		if len(fields) >= 2 && strings.EqualFold(fields[0], "APDU") {
			var direction string
			switch fields[1] {
			case "->":
				if pending != nil {
					return nil, invalid(line, stepNumber, "missing APDU response before next request")
				}
				direction = "request"
			case "<-":
				if pending == nil {
					return nil, invalid(line, stepNumber, "response has no request")
				}
				direction = "response"
			default:
				return nil, invalid(line, stepNumber, "unknown APDU direction")
			}
			data, offset := decodeFrame(fields[2:])
			if data == nil {
				return nil, invalid(line, stepNumber, "%s byte %d has invalid hex", direction, offset+1)
			}
			if fields[1] == "->" {
				pending = data
			} else {
				script.steps = append(script.steps, step{kind: exchange, request: pending, response: data})
				pending = nil
			}
			continue
		}
		if fields[0] == "!error" {
			if pending == nil || len(fields) != 2 {
				return nil, invalid(line, stepNumber, "unpaired response error")
			}
			var fault faultKind
			switch fields[1] {
			case "not-transmitted":
				fault = notTransmitted
			case "transport":
				fault = transport
			default:
				return nil, invalid(line, stepNumber, "unknown response error class")
			}
			script.steps = append(script.steps, step{kind: exchange, request: pending, fault: fault})
			pending = nil
			continue
		}
		if pending != nil {
			return nil, invalid(line, stepNumber, "missing APDU response")
		}
		if len(fields) != 1 {
			return nil, invalid(line, stepNumber, "unknown directive")
		}
		switch fields[0] {
		case "begin":
			script.steps = append(script.steps, step{kind: begin})
			script.hasTransactions = true
		case "end":
			script.steps = append(script.steps, step{kind: end})
			script.hasTransactions = true
		case "reconnect":
			script.steps = append(script.steps, step{kind: reconnect})
		default:
			return nil, invalid(line, stepNumber, "unknown directive")
		}
	}
	if pending != nil {
		return nil, invalid(line, len(script.steps)+1, "missing APDU response")
	}
	return script, nil
}

func invalid(line, step int, format string, args ...any) error {
	return fmt.Errorf("%w at line %d, step %d: %s", ErrInvalidTrace, line, step, fmt.Sprintf(format, args...))
}

func decodeFrame(fields []string) (data []byte, offset int) {
	encoded := strings.Join(fields, "")
	if encoded == "" {
		return nil, 0
	}
	data = make([]byte, hex.DecodedLen(len(encoded)))
	offset, err := hex.Decode(data, []byte(encoded))
	if err != nil {
		return nil, offset
	}
	return data, 0
}
