package pcsc

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/ebfe/scard"
)

var apduLogger atomic.Pointer[func(direction string, payload []byte)]

// SetAPDULogger configures a callback that receives APDU request and response
// frames sent through the PC/SC transport. Callbacks run outside the native
// operation reservation and can call other card methods.
func SetAPDULogger(logger func(direction string, payload []byte)) {
	if logger == nil {
		apduLogger.Store(nil)
		return
	}
	apduLogger.Store(&logger)
}

// Card wraps scard.Card and implements the transport-level card interface.
// Value copies share the same connection and cleanup state.
type Card struct {
	state *cardState
}

type cardState struct {
	card    cardHandle
	context *contextState

	// The context mutex protects the card lifecycle state.
	operationDone     chan struct{}
	transactions      int
	retired           bool
	closeRequested    bool
	disconnectStarted bool
	closeErr          error
}

type cardHandle interface {
	Transmit([]byte) ([]byte, error)
	BeginTransaction() error
	EndTransaction(scard.Disposition) error
	Disconnect(scard.Disposition) error
}

var (
	errCardRetired   = errors.New("pcsc: card connection is retired")
	errNoTransaction = errors.New("pcsc: no active card transaction")
)

// Transmit sends the given APDU command to the card and returns the response.
func (c *Card) Transmit(command []byte) ([]byte, error) {
	state := c.state
	if logger := apduLogger.Load(); logger != nil {
		state.context.mu.Lock()
		retired := state.isRetired()
		state.context.mu.Unlock()
		if retired {
			return nil, errCardRetired
		}
		(*logger)("->", command)
	}
	if err := state.startOperation(context.Background(), false); err != nil {
		return nil, err
	}
	response, err, retired := state.transmitNative(command)
	if err != nil {
		response = nil
		err = wrapError("transmit", err)
	} else if logger := apduLogger.Load(); logger != nil {
		(*logger)("<-", response)
	}
	if retired {
		return nil, errors.Join(errCardRetired, err)
	}
	return response, err
}

func (c *cardState) transmitNative(command []byte) (response []byte, err error, retired bool) {
	defer func() { retired = c.finishOperation() }()
	response, err = c.card.Transmit(command)
	return
}

// Begin starts a transaction on the card.
func (c *Card) Begin() error {
	return c.BeginContext(context.Background())
}

// BeginContext acquires a transaction within the caller's context. Cancellation
// returns the context error and retires the connection if acquisition has
// claimed it. Native Begin may still be running after this method returns.
// Its worker ends any late transaction before honoring a pending Close or
// Context.Release.
func (c *Card) BeginContext(ctx context.Context) error {
	state := c.state
	if err := state.startOperation(ctx, false); err != nil {
		return err
	}

	// accepted is set under the lifecycle lock when the worker hands the caller
	// its result. Until then, only the worker can end a late transaction.
	var accepted bool
	if ctx.Done() == nil {
		return state.acquire(ctx, &accepted)
	}
	result := make(chan error, 1)
	go func() { result <- state.acquire(ctx, &accepted) }()
	select {
	case err := <-result:
		// The result send publishes accepted.
		if !accepted && ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	case <-ctx.Done():
		state.context.mu.Lock()
		if accepted {
			state.context.mu.Unlock()
			return <-result
		}
		state.retired = true
		state.context.mu.Unlock()
		return ctx.Err()
	}
}

func (c *cardState) acquire(ctx context.Context, accepted *bool) error {
	err := c.beginNative(ctx)
	c.context.mu.Lock()
	if !c.isRetired() && ctx.Err() == nil {
		if err == nil {
			c.transactions++
		}
		*accepted = true
		c.releaseOperation()
		c.context.mu.Unlock()
		return err
	}
	c.retired = true
	c.context.mu.Unlock()
	if err == nil {
		err = c.endNative()
	}
	c.finishOperation()
	return errors.Join(errCardRetired, err)
}

func (c *cardState) beginNative(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.card.BeginTransaction(); err != nil {
		return wrapError("begin transaction", err)
	}
	return nil
}

// End ends a transaction on the card. A native End failure retires the
// connection. Close it and reconnect before starting new card work.
func (c *Card) End() error {
	state := c.state
	if err := state.startOperation(context.Background(), true); err != nil {
		return err
	}
	err := state.endNative()
	state.context.mu.Lock()
	state.transactions--
	if err != nil {
		state.retired = true
	}
	state.context.mu.Unlock()
	state.finishOperation()
	return err
}

func (c *cardState) endNative() error {
	if err := c.card.EndTransaction(scard.LeaveCard); err != nil {
		return wrapError("end transaction", err)
	}
	return nil
}

// Close retires the card connection. It disconnects an idle card before
// returning. An in-flight native call or active transaction defers disconnection
// until the call returns and the transaction owner calls End.
func (c *Card) Close() error {
	state := c.state
	state.context.mu.Lock()
	disconnect := state.requestClose()
	err := state.closeErr
	state.context.mu.Unlock()
	if disconnect {
		return state.disconnect()
	}
	return err
}

// requestClose is called with the context mutex held.
func (c *cardState) requestClose() bool {
	c.retired = true
	c.closeRequested = true
	return c.claimDisconnect()
}

func (c *cardState) disconnect() error {
	var closeErr error
	if err := c.card.Disconnect(scard.LeaveCard); err != nil {
		closeErr = wrapError("disconnect", err)
	}
	c.context.cardClosed(c, closeErr)
	return closeErr
}

func (c *cardState) startOperation(ctx context.Context, ending bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.context.mu.Lock()
		// Cancellation may have happened while waiting for the lifecycle lock.
		if err := ctx.Err(); err != nil {
			c.context.mu.Unlock()
			return err
		}
		if c.isRetired() && (!ending || c.transactions == 0) {
			c.context.mu.Unlock()
			return errCardRetired
		}
		if ending && c.transactions == 0 {
			c.context.mu.Unlock()
			return errNoTransaction
		}
		done := c.operationDone
		if done == nil {
			c.operationDone = make(chan struct{})
			c.context.mu.Unlock()
			return nil
		}
		c.context.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *cardState) finishOperation() bool {
	c.context.mu.Lock()
	c.releaseOperation()
	retired := c.isRetired()
	disconnect := c.claimDisconnect()
	c.context.mu.Unlock()
	if disconnect {
		_ = c.disconnect()
	}
	return retired
}

// isRetired and releaseOperation are called with the context mutex held.
func (c *cardState) isRetired() bool {
	return c.retired || c.context.releaseRequested
}

func (c *cardState) releaseOperation() {
	close(c.operationDone)
	c.operationDone = nil
}

// claimDisconnect is called with the context mutex held.
func (c *cardState) claimDisconnect() bool {
	if !c.closeRequested || c.disconnectStarted || c.operationDone != nil || c.transactions != 0 {
		return false
	}
	c.disconnectStarted = true
	return true
}
