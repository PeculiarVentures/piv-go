package piv

import (
	"errors"

	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

// apduExchange carries the logical command's evidence and logging scope to
// every frame, including protected frames and response continuations.
type apduExchange struct {
	command         *operation.Command
	suppressLogging bool
}

// transmitOperationFrame observes the client boundary and, for the built-in
// secure channel, the lower protected frames.
func (e apduExchange) transmitOperationFrame(card Card, data []byte, continuation bool) ([]byte, error) {
	if e.command == nil && !e.suppressLogging {
		return card.Transmit(data)
	}
	switch card := card.(type) {
	case *LoggedCard:
		return card.transmitThrough(data, !e.suppressLogging, func(inner Card, raw []byte) ([]byte, error) {
			return e.transmitOperationFrame(inner, raw, continuation)
		})
	case *SecureChannel:
		if e.command == nil {
			return card.transmit(data, e, continuation)
		}
		header := [4]byte(data)
		raw, err := card.transmit(data, e, continuation)
		frame := operationFrame(header, raw, err, operation.SecureResult, continuation, true)
		if frame.Intermediate && frame.Reply == operation.Valid {
			frame.Reply = operation.Synthetic
		}
		e.command.Record(frame)
		return raw, err
	default:
		return e.transmitTransportFrame(card, data, operation.Plain, continuation)
	}
}

// transmitProtectedFrame observes the physical exchange beneath SecureChannel.
// Its outer status is only a framing result. The MAC-verified logical status
// is recorded separately by transmitOperationFrame.
func (e apduExchange) transmitProtectedFrame(card Card, data []byte, continuation bool) ([]byte, error) {
	if e.command == nil && !e.suppressLogging {
		return card.Transmit(data)
	}
	if logger, ok := card.(*LoggedCard); ok {
		return logger.transmitThrough(data, !e.suppressLogging, func(inner Card, raw []byte) ([]byte, error) {
			return e.transmitProtectedFrame(inner, raw, continuation)
		})
	}
	return e.transmitTransportFrame(card, data, operation.Protected, continuation)
}

func (e apduExchange) transmitTransportFrame(card Card, data []byte, layer operation.Layer, continuation bool) ([]byte, error) {
	if e.command == nil {
		return e.transmitTransport(card, data)
	}
	header := [4]byte(data)
	raw, err := e.transmitTransport(card, data)
	e.command.Record(operationFrame(header, raw, err, layer, continuation, directAPDUResponse(card)))
	return raw, err
}

func (e apduExchange) transmitTransport(card Card, data []byte) ([]byte, error) {
	if e.suppressLogging {
		// A secure channel below a protected exchange keeps the suppression
		// scope without recording its frames in the outer command's evidence.
		if secure, ok := card.(*SecureChannel); ok {
			return secure.transmit(data, apduExchange{suppressLogging: true}, false)
		}
		// Only the transport itself can suppress its logger. A method
		// promoted through embedding may decline to handle the exchange.
		if transport, ok := card.(interface {
			TransmitWithoutAPDULogging(transport any, command []byte) ([]byte, bool, error)
		}); ok {
			if raw, handled, err := transport.TransmitWithoutAPDULogging(card, data); handled || raw != nil || err != nil {
				return raw, err
			}
		}
	}
	return card.Transmit(data)
}

func directAPDUResponse(card Card) bool {
	direct, ok := card.(DirectAPDUCard)
	return ok && direct.DirectAPDUResponses(card)
}

func operationFrame(header [4]byte, response []byte, err error, layer operation.Layer, continuation, direct bool) operation.Frame {
	frame := operation.Frame{
		Header: header, Layer: layer, Continuation: continuation, Intermediate: header[0]&0x10 != 0,
	}
	switch {
	case direct && err == nil && len(response) >= 2:
		frame.Reply = operation.Valid
		frame.Status = uint16(response[len(response)-2])<<8 | uint16(response[len(response)-1])
	case len(response) == 0 && errors.Is(err, iso7816.ErrNotTransmitted):
		frame.Reply = operation.Unsent
	}
	return frame
}
