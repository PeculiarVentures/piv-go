package piv

import (
	"errors"

	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

// transmitOperationFrame observes the client boundary and, for the built-in
// secure channel, the lower protected frames. Logging preserves both layers.
func transmitOperationFrame(card Card, data []byte, command *operation.Command, continuation bool) ([]byte, error) {
	if command == nil {
		return card.Transmit(data)
	}
	switch card := card.(type) {
	case *LoggedCard:
		return card.transmitThrough(data, func(inner Card, raw []byte) ([]byte, error) {
			return transmitOperationFrame(inner, raw, command, continuation)
		})
	case *SecureChannel:
		header := [4]byte(data)
		raw, err := card.transmit(data, command, continuation)
		frame := operationFrame(header, raw, err, operation.SecureResult, continuation, true)
		if frame.Intermediate && frame.Reply == operation.Valid {
			frame.Reply = operation.Synthetic
		}
		command.Record(frame)
		return raw, err
	default:
		header := [4]byte(data)
		raw, err := card.Transmit(data)
		command.Record(operationFrame(header, raw, err, operation.Plain, continuation, directAPDUResponse(card)))
		return raw, err
	}
}

// transmitProtectedFrame observes the physical exchange beneath SecureChannel.
// Its outer status is only a framing result. The MAC-verified logical status
// is recorded separately by transmitOperationFrame.
func transmitProtectedFrame(card Card, data []byte, command *operation.Command, continuation bool) ([]byte, error) {
	if command == nil {
		return card.Transmit(data)
	}
	if logger, ok := card.(*LoggedCard); ok {
		return logger.transmitThrough(data, func(inner Card, raw []byte) ([]byte, error) {
			return transmitProtectedFrame(inner, raw, command, continuation)
		})
	}
	header := [4]byte(data)
	raw, err := card.Transmit(data)
	command.Record(operationFrame(header, raw, err, operation.Protected, continuation, directAPDUResponse(card)))
	return raw, err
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
