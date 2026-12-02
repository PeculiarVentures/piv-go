package piv

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
)

var errTransactionEnded = errors.New("piv: scoped transaction has ended")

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
	return c != nil && c.transaction != nil && c.transaction.Load()
}

// SelectForTransaction selects PIV while preserving an already established
// secure messaging channel. Call this after acquiring a new transaction.
func (c *Client) SelectForTransaction() error {
	if c == nil || c.card == nil {
		return fmt.Errorf("piv: card transport is required")
	}
	if c.transaction != nil && !c.InTransaction() {
		return errTransactionEnded
	}
	if selected, err := preservePIVSelection(c.card); selected || err != nil {
		return err
	}
	return c.Select()
}

func preservePIVSelection(card Card) (bool, error) {
	if selected, ok := card.(interface{ preservePIVSelection() (bool, error) }); ok {
		return selected.preservePIVSelection()
	}
	return false, nil
}

// WithTransaction serializes transaction scopes on this client and runs fn
// with a scoped client. Calls on the scoped client reuse the transaction.
// Use the scoped client for all commands in fn and finish them before fn returns.
// Calling a method that acquires the original client's lock from fn can
// deadlock because the transaction holds that lock until fn returns.
// The callback controls applet selection and manages its own cancellation.
// Context always controls waiting for the client lock. Canceling an in-flight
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

	select {
	case c.transactionGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-c.transactionGate }()
	if err := beginCardTransaction(ctx, c.card); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			return errors.Join(ctxErr, err)
		}
		return err
	}

	scope := &atomic.Bool{}
	scope.Store(true)
	callbackSucceeded := false
	defer func() {
		scope.Store(false)
		if endErr := c.card.End(); endErr != nil {
			resultErr = &TransactionEndError{CallbackSucceeded: callbackSucceeded, CallbackError: resultErr, Err: endErr}
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	resultErr = fn(&Client{card: c.card, transaction: scope})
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
