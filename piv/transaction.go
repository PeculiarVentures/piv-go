package piv

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

var errTransactionEnded = errors.New("piv: scoped transaction has ended")

type transactionScope struct {
	active        atomic.Bool
	exchange      sync.Mutex
	secureChannel *SecureChannel
}

func (s *transactionScope) acquireExchange() error {
	if !s.active.Load() {
		return errTransactionEnded
	}
	s.exchange.Lock()
	if !s.active.Load() {
		s.exchange.Unlock()
		return errTransactionEnded
	}
	return nil
}

func (s *transactionScope) expire() {
	s.active.Store(false)
	// Wait for any command already admitted before ending the transaction.
	s.exchange.Lock()
	s.secureChannel = nil
	s.exchange.Unlock()
}

// TransactionEndError reports a failure releasing an acquired transaction.
// CallbackSucceeded reports that the callback returned nil. CallbackError
// records any operation error, including cancellation before callback entry.
type TransactionEndError struct {
	CallbackSucceeded bool
	CallbackError     error
	Err               error
}

func (e *TransactionEndError) Error() string {
	if e.CallbackSucceeded {
		return fmt.Sprintf("piv: transaction callback completed and ending the transaction failed: %v", e.Err)
	}
	if e.CallbackError != nil {
		return fmt.Sprintf("piv: transaction operation failed (%v) and ending the transaction failed: %v", e.CallbackError, e.Err)
	}
	return fmt.Sprintf("piv: ending the transaction failed: %v", e.Err)
}

func (e *TransactionEndError) Unwrap() []error {
	var causes []error
	if e.CallbackError != nil {
		causes = append(causes, e.CallbackError)
	}
	if e.Err != nil {
		causes = append(causes, e.Err)
	}
	return causes
}

// InTransaction reports whether this client is a scoped view of an active
// transaction. A root client always returns false.
func (c *Client) InTransaction() bool {
	return c != nil && c.transaction != nil && c.transaction.active.Load()
}

// SelectForTransaction selects PIV while preserving an already established
// secure messaging channel. Call this after acquiring a new transaction.
func (c *Client) SelectForTransaction() error {
	if selected, err := c.SecureMessagingActive(); selected || err != nil {
		return err
	}
	return c.Select()
}

// SecureMessagingActive reports whether a secure channel is active on this
// client or within its transaction scope. Query it within the transaction
// before switching applets. A client on the original transport continues
// to send plain APDUs even if this method reports an active channel. Send
// protected commands through the client returned by OpenSecureMessaging.
func (c *Client) SecureMessagingActive() (bool, error) {
	release, err := c.acquireExchange()
	if err != nil {
		return false, err
	}
	defer release()
	if c.transaction != nil && c.transaction.secureChannel != nil {
		return c.transaction.secureChannel.preservePIVSelection()
	}
	return preservePIVSelection(c.card)
}

func preservePIVSelection(card Card) (bool, error) {
	if selected, ok := card.(interface{ preservePIVSelection() (bool, error) }); ok {
		return selected.preservePIVSelection()
	}
	return false, nil
}

// WithTransaction reserves the connection and runs fn with a scoped client.
// Use that client for all commands and nested transactions in fn, and finish
// them before fn returns. Root clients using this coordinator wait until the
// scope ends. Commands on an expired scoped client are rejected.
// The callback controls applet selection and manages its own cancellation.
// Context always controls waiting for the coordinator. Canceling an in-flight
// transport acquisition requires support from the underlying card.
func (c *Client) WithTransaction(ctx context.Context, fn func(*Client) error) (resultErr error) {
	if c == nil || c.card == nil {
		return fmt.Errorf("piv: card transport is required")
	}
	if ctx == nil || fn == nil {
		return fmt.Errorf("piv: transaction context and callback are required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.transaction != nil {
		if !c.InTransaction() {
			return errTransactionEnded
		}
		return fn(c)
	}

	if err := c.coordinator.acquire(ctx); err != nil {
		return err
	}
	defer c.coordinator.release()
	if err := beginCardTransaction(ctx, c.card); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			return errors.Join(ctxErr, err)
		}
		return err
	}

	scope := new(transactionScope)
	scope.active.Store(true)
	callbackSucceeded := false
	defer func() {
		scope.expire()
		if endErr := c.card.End(); endErr != nil {
			resultErr = &TransactionEndError{CallbackSucceeded: callbackSucceeded, CallbackError: resultErr, Err: endErr}
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	scoped := *c
	scoped.transaction = scope
	resultErr = fn(&scoped)
	callbackSucceeded = resultErr == nil
	return resultErr
}

// beginCardTransaction uses an optional context-aware transport. A nil return
// always transfers responsibility for End to the caller.
func beginCardTransaction(ctx context.Context, card Card) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if card, ok := card.(interface{ BeginContext(context.Context) error }); ok {
		return card.BeginContext(ctx)
	}
	return card.Begin()
}
