package replay

import (
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

// Card is one transport handle for a replay cursor.
type Card struct {
	cursor *cursor
	closed bool
	failed bool
}

type cursor struct {
	mu      sync.Mutex
	script  *Script
	index   int
	problem error
	active  *Card
}

// New creates a fresh cursor at the start of script.
func New(script *Script) *Card {
	if script == nil {
		script = &Script{}
	}
	cursor := &cursor{script: script}
	card := &Card{cursor: cursor}
	cursor.active = card
	return card
}

// DirectAPDUResponses attests only to exchanges through this exact handle.
func (c *Card) DirectAPDUResponses(transport any) bool { return transport == c }

// Transmit compares one request and returns only its recorded response.
func (c *Card) Transmit(request []byte) ([]byte, error) {
	r := c.cursor
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.closed || r.active != c {
		return nil, errors.Join(iso7816.ErrNotTransmitted, ErrClosed)
	}
	step, err := r.expect(exchange)
	if err != nil {
		return nil, err
	}
	if c.failed {
		return nil, r.fail("request on a failed handle")
	}
	for i := 0; i < min(len(step.request), len(request)); i++ {
		if step.request[i] != request[i] {
			return nil, r.fail("request differs at byte %d", i+1)
		}
	}
	if len(step.request) != len(request) {
		return nil, r.fail("request length differs at byte %d", min(len(step.request), len(request))+1)
	}
	r.index++
	switch step.fault {
	case notTransmitted:
		return nil, errors.Join(iso7816.ErrNotTransmitted, ErrTransport)
	case transport:
		c.failed = true
		return nil, ErrTransport
	}
	return slices.Clone(step.response), nil
}

// Begin consumes a begin marker when the script records transaction boundaries.
func (c *Card) Begin() error { return c.transaction(begin) }

// End consumes an end marker when the script records transaction boundaries.
func (c *Card) End() error { return c.transaction(end) }

func (c *Card) transaction(kind stepKind) error {
	r := c.cursor
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.closed || r.active != c {
		return ErrClosed
	}
	if !r.script.hasTransactions {
		return r.problem
	}
	if _, err := r.expect(kind); err != nil {
		return err
	}
	r.index++
	return nil
}

// Close closes this handle. Verify remains available on the closed handle.
func (c *Card) Close() error {
	c.cursor.mu.Lock()
	defer c.cursor.mu.Unlock()
	c.closed = true
	return nil
}

// Reconnect consumes a reconnect marker after Close and returns a fresh handle.
func (c *Card) Reconnect() (*Card, error) {
	r := c.cursor
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active != c {
		return nil, ErrClosed
	}
	if !c.closed {
		return nil, r.fail("reconnect requires a closed handle")
	}
	if _, err := r.expect(reconnect); err != nil {
		return nil, err
	}
	r.index++
	next := &Card{cursor: r}
	r.active = next
	return next, nil
}

// Verify reports the first trace mismatch, including an unfinished script.
func (c *Card) Verify() error {
	r := c.cursor
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.problem == nil && r.index < len(r.script.steps) {
		r.fail("missing %s", r.script.steps[r.index].kind)
	}
	return r.problem
}

func (r *cursor) expect(kind stepKind) (step, error) {
	if r.problem != nil {
		return step{}, r.problem
	}
	if r.index == len(r.script.steps) {
		return step{}, r.fail("extra %s", kind)
	}
	step := r.script.steps[r.index]
	if step.kind != kind {
		return step, r.fail("expected %s, got %s", step.kind, kind)
	}
	return step, nil
}

func (r *cursor) fail(format string, args ...any) error {
	if r.problem == nil {
		r.problem = fmt.Errorf("%w at step %d: %s", ErrMismatch, r.index+1, fmt.Sprintf(format, args...))
	}
	return r.problem
}
