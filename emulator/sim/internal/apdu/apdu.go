// Package apdu parses the command forms accepted by the simulator.
package apdu

import (
	"encoding/binary"
	"errors"
)

var ErrLength = errors.New("invalid APDU length")

// Command preserves whether Le was supplied and whether the encoding was extended.
type Command struct {
	CLA, INS, P1, P2 byte
	Channel          uint8
	Proprietary      bool
	Chain            bool
	Secure           bool
	Extended         bool
	HasLe            bool
	Le               int
	Data             []byte
}

// Parse returns a borrowed data slice. It populates the header even when
// the body length is invalid.
func Parse(raw []byte) (Command, error) {
	if len(raw) < 4 {
		return Command{}, ErrLength
	}
	c := Command{
		CLA: raw[0], INS: raw[1], P1: raw[2], P2: raw[3],
		Channel: raw[0] & 3, Proprietary: raw[0]&0x80 != 0,
		Chain: raw[0]&0x10 != 0, Secure: raw[0]&0x0c != 0,
		Le: -1,
	}
	body := raw[4:]
	switch {
	case len(body) == 0:
		return c, nil
	case len(body) == 1:
		return c.withLe(int(body[0]), 256), nil
	case body[0] != 0:
		return c.withData(body[1:], int(body[0]), 1)
	case len(body) < 3:
		return c, ErrLength
	}
	c.Extended = true
	length := int(binary.BigEndian.Uint16(body[1:3]))
	if len(body) == 3 {
		return c.withLe(length, 65536), nil
	}
	if length == 0 {
		return c, ErrLength
	}
	return c.withData(body[3:], length, 2)
}

// SupportedClass recognizes first interindustry and proprietary CLA coding
// with channels 0–3. V1 has no Secure Messaging.
func (c Command) SupportedClass() bool {
	return c.CLA&0x60 == 0 && !c.Secure
}

func (c Command) withLe(length, maximum int) Command {
	if length == 0 {
		length = maximum
	}
	c.HasLe = true
	c.Le = length
	return c
}

func (c Command) withData(body []byte, dataLength, leLength int) (Command, error) {
	if len(body) != dataLength && len(body) != dataLength+leLength {
		return c, ErrLength
	}
	c.Data = body[:dataLength]
	if len(body) == dataLength {
		return c, nil
	}
	if leLength == 1 {
		return c.withLe(int(body[dataLength]), 256), nil
	}
	return c.withLe(int(binary.BigEndian.Uint16(body[dataLength:])), 65536), nil
}
