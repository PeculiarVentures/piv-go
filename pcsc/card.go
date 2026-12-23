package pcsc

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/ebfe/scard"
)

var apduLogger atomic.Pointer[func(direction string, payload []byte)]

// SetAPDULogger configures a callback that receives APDU request and response
// frames from ordinary PC/SC transport exchanges. Sensitive operations can
// suppress the callback for their own exchanges. Callbacks run outside the
// native operation reservation and can call other card methods. A callback
// must be safe for concurrent use. Events from concurrent calls may interleave.
func SetAPDULogger(logger func(direction string, payload []byte)) {
	if logger == nil {
		apduLogger.Store(nil)
		return
	}
	apduLogger.Store(&logger)
}

// Card wraps scard.Card and implements the transport-level card interface.
// Value copies share the same connection and cleanup state.
// Callers sharing a connection must coordinate whole transactions themselves.
type Card struct {
	state *cardState
}

type cardState struct {
	card    cardHandle
	context *contextState

	// The context mutex protects the card lifecycle state.
	operationActive bool
	operationDone   chan struct{}
	transactions    int
	retired         bool
	retiredSignal   chan struct{}
	closeRequested  bool
	disconnecting   bool
	closeResult     *cleanupResult
	lateEndErr      error
}

type cardHandle interface {
	Transmit([]byte) ([]byte, error)
	BeginTransaction() error
	EndTransaction(scard.Disposition) error
	Disconnect(scard.Disposition) error
}

// DirectAPDUResponses reports that Transmit returns the result of one native
// APDU exchange.
func (c *Card) DirectAPDUResponses(transport any) bool { return c == transport }

// Transmit sends an APDU command to the card and returns the native result.
// An error matching iso7816.ErrNotTransmitted reports a rejection before the
// native Transmit call and also matches the original rejection cause.
func (c *Card) Transmit(command []byte) ([]byte, error) {
	return c.transmit(command, true)
}

// TransmitWithoutAPDULogging exchanges one APDU without invoking the PC/SC
// APDU logger. It handles the exchange only when transport identifies this
// receiver, so a wrapper embedding Card retains control of its own Transmit.
func (c *Card) TransmitWithoutAPDULogging(transport any, command []byte) (response []byte, handled bool, err error) {
	if c != transport {
		return nil, false, nil
	}
	response, err = c.transmit(command, false)
	return response, true, err
}

func (c *Card) transmit(command []byte, log bool) ([]byte, error) {
	state := c.state
	if logger := apduLogger.Load(); log && logger != nil {
		state.context.mu.Lock()
		retired := state.retired
		state.context.mu.Unlock()
		if retired {
			return nil, notTransmittedError{ErrCardRetired}
		}
		(*logger)("->", command)
	}
	if err := state.startOperation(nil, false); err != nil {
		return nil, notTransmittedError{err}
	}
	response, err := state.transmitNative(command)
	if err != nil {
		return nil, wrapError("transmit", err)
	}
	if logger := apduLogger.Load(); log && logger != nil {
		(*logger)("<-", response)
	}
	return response, nil
}

func (c *cardState) transmitNative(command []byte) ([]byte, error) {
	defer c.finishOperation()
	return c.card.Transmit(command)
}

// Begin starts a transaction on the card.
func (c *Card) Begin() error {
	return c.BeginContext(context.Background())
}

// BeginContext acquires a transaction within the caller's context. Cancellation
// before reservation returns the context error. Cancellation after reservation
// and before ownership transfers retires the connection. The result then
// matches both the context error and ErrCardRetired. Native Begin may still be
// running after this method returns.
// Its worker ends any late transaction before honoring a pending Close or
// Context.Release.
func (c *Card) BeginContext(ctx context.Context) error {
	state := c.state
	canceled := ctx.Done()
	select {
	case <-canceled:
		return ctx.Err()
	default:
	}
	if err := state.startOperation(canceled, false); err != nil {
		if err == context.Canceled {
			return ctx.Err()
		}
		return err
	}

	// accepted is set under the lifecycle lock when the worker hands the caller
	// its result. Until then, only the worker can end a late transaction.
	var accepted bool
	if canceled == nil {
		return state.acquire(nil, &accepted)
	}
	result := make(chan error, 1)
	go func() { result <- state.acquire(canceled, &accepted) }()
	select {
	case err := <-result:
		// The result send publishes accepted.
		if !accepted {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return errors.Join(ctxErr, ErrCardRetired)
			}
		}
		return err
	case <-canceled:
		state.context.mu.Lock()
		if accepted {
			state.context.mu.Unlock()
			return <-result
		}
		state.retire()
		state.context.mu.Unlock()
		return errors.Join(ctx.Err(), ErrCardRetired)
	}
}

func (c *cardState) acquire(canceled <-chan struct{}, accepted *bool) error {
	err := c.beginNative(canceled)
	c.context.mu.Lock()
	select {
	case <-canceled:
		c.retire()
	default:
	}
	if !c.retired {
		if err == nil {
			c.transactions++
		}
		*accepted = true
		c.releaseOperation()
		c.context.mu.Unlock()
		return err
	}
	c.context.mu.Unlock()
	if err == nil {
		err = c.endNative()
		if err != nil {
			c.context.mu.Lock()
			c.lateEndErr = err
			c.context.mu.Unlock()
		}
	}
	c.finishOperation()
	return errors.Join(ErrCardRetired, err)
}

func (c *cardState) beginNative(canceled <-chan struct{}) error {
	select {
	case <-canceled:
		return context.Canceled
	default:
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
	if err := state.startOperation(nil, true); err != nil {
		return err
	}
	err := state.endNative()
	state.context.mu.Lock()
	state.transactions--
	if err != nil {
		state.retire()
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
// until the call returns and the transaction owner calls End. Use WaitClosed
// to obtain the result after deferred cleanup. Before context release,
// another Close retries a failed Disconnect if the handle may still be live.
func (c *Card) Close() error {
	state := c.state
	state.context.mu.Lock()
	disconnect := state.requestClose()
	err := state.closeResult.err
	state.context.mu.Unlock()
	if disconnect {
		return state.disconnect()
	}
	return err
}

// WaitClosed waits for cleanup requested by Close or Context.Release and returns
// its result, including any error ending a late transaction. It observes the
// cleanup attempt current when it is called, or the first attempt if none has
// been requested. The context limits only the wait.
func (c *Card) WaitClosed(ctx context.Context) error {
	state := c.state
	state.context.mu.Lock()
	if state.closeResult == nil {
		state.closeResult = newCleanupResult()
	}
	result := state.closeResult
	state.context.mu.Unlock()
	return result.wait(ctx)
}

// requestClose is called with the context mutex held.
func (c *cardState) requestClose() bool {
	c.retire()
	c.closeRequested = true
	if c.closeResult == nil {
		c.closeResult = newCleanupResult()
	}
	return c.claimDisconnect()
}

func (c *cardState) disconnect() error {
	return c.context.cardClosed(c, c.card.Disconnect(scard.LeaveCard))
}

// startOperation reports a closed cancellation channel as context.Canceled.
// BeginContext reads the caller's actual context error after the lock is free.
func (c *cardState) startOperation(canceled <-chan struct{}, ending bool) error {
	for {
		c.context.mu.Lock()
		select {
		case <-canceled:
			c.context.mu.Unlock()
			return context.Canceled
		default:
		}
		if c.retired && (!ending || c.transactions == 0) {
			c.context.mu.Unlock()
			return ErrCardRetired
		}
		if ending && c.transactions == 0 {
			c.context.mu.Unlock()
			return ErrNoTransaction
		}
		if !c.operationActive {
			c.operationActive = true
			c.context.mu.Unlock()
			return nil
		}
		if c.operationDone == nil {
			c.operationDone = make(chan struct{})
		}
		done := c.operationDone
		var retired <-chan struct{}
		if !ending {
			if c.retiredSignal == nil {
				c.retiredSignal = make(chan struct{})
			}
			retired = c.retiredSignal
		}
		c.context.mu.Unlock()
		select {
		case <-done:
		case <-retired:
		case <-canceled:
			return context.Canceled
		}
	}
}

func (c *cardState) finishOperation() {
	c.context.mu.Lock()
	c.releaseOperation()
	disconnect := c.claimDisconnect()
	c.context.mu.Unlock()
	if disconnect {
		// Close or Release was deferred. Publish its result independently.
		go c.disconnect()
	}
}

// retire and releaseOperation are called with the context mutex held.
func (c *cardState) retire() {
	c.retired = true
	if c.retiredSignal != nil {
		close(c.retiredSignal)
		c.retiredSignal = nil
	}
}

func (c *cardState) releaseOperation() {
	c.operationActive = false
	if c.operationDone != nil {
		close(c.operationDone)
		c.operationDone = nil
	}
}

// claimDisconnect is called with the context mutex held.
func (c *cardState) claimDisconnect() bool {
	if !c.closeRequested || c.disconnecting || c.operationActive || c.transactions != 0 {
		return false
	}
	if c.closeResult.completed {
		if !c.closeResult.retryable {
			return false
		}
		c.closeResult = newCleanupResult()
	}
	c.disconnecting = true
	return true
}
