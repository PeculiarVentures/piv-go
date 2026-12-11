package pcsc

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

var (
	// ErrCardRetired indicates that the connection no longer accepts new operations.
	ErrCardRetired = errors.New("pcsc: card connection is retired")
	// ErrNoTransaction indicates that End was called on a live card without an active transaction.
	ErrNoTransaction = errors.New("pcsc: no active card transaction")
	// ErrContextReleased indicates that release of the context has been requested.
	ErrContextReleased = errors.New("pcsc: context release requested")
)

// Error represents a PC/SC transport error.
type Error struct {
	Op  string
	Err error
}

func (e *Error) Error() string {
	return fmt.Sprintf("pcsc: %s: %v", e.Op, e.Err)
}

func (e *Error) Unwrap() error {
	return e.Err
}

func wrapError(op string, err error) error {
	return &Error{Op: op, Err: err}
}

type notTransmittedError struct{ cause error }

func (e notTransmittedError) Error() string        { return e.cause.Error() }
func (e notTransmittedError) Unwrap() error        { return e.cause }
func (e notTransmittedError) Is(target error) bool { return target == iso7816.ErrNotTransmitted }
