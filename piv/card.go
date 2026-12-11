package piv

import (
	"errors"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

// Card defines the interface for smart card communication.
// This abstraction allows the PIV layer to be independent of the transport.
type Card interface {
	// Transmit exchanges one APDU with the transport. For a rejection before
	// sending the APDU, implementations may return an error matching
	// iso7816.ErrNotTransmitted in addition to the cause.
	Transmit(command []byte) ([]byte, error)
	Begin() error
	End() error
	Close() error
}

// withoutNotTransmitted preserves the cause while withholding the
// frame-level marker when the enclosing exchange may have sent data.
func withoutNotTransmitted(err error) error {
	if errors.Is(err, iso7816.ErrNotTransmitted) {
		return &partialTransmitError{cause: err}
	}
	return err
}

func (c *Client) commandChainError(err error, earlierFragment bool) error {
	if err == nil || !earlierFragment {
		return err
	}
	card := c.card
	for {
		switch transport := card.(type) {
		case *SecureChannel:
			// Secure messaging acknowledges input fragments locally. Its
			// final exchange reports whether any protected frame was sent.
			return err
		case *LoggedCard:
			card = transport.inner
		default:
			return withoutNotTransmitted(err)
		}
	}
}

// partialTransmitError forwards inspection explicitly because unwrapping
// would expose the frame-local marker at the enclosing exchange boundary.
type partialTransmitError struct{ cause error }

func (e *partialTransmitError) Error() string { return e.cause.Error() }

func (e *partialTransmitError) Is(target error) bool {
	return target != iso7816.ErrNotTransmitted && errors.Is(e.cause, target)
}

func (e *partialTransmitError) As(target any) bool { return errors.As(e.cause, target) }
