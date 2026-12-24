//go:build windows || (cgo && (darwin || linux))

package main

import (
	"slices"

	"github.com/PeculiarVentures/piv-go/piv"
	"github.com/ebfe/scard"
)

func listPCSCReaders() ([]string, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, errCardTransport
	}
	readers, err := ctx.ListReaders()
	releaseErr := ctx.Release()
	if err == scard.ErrNoReadersAvailable && releaseErr == nil {
		return nil, nil
	}
	if err != nil || releaseErr != nil {
		return nil, errCardTransport
	}
	slices.Sort(readers)
	return readers, nil
}

func physicalBackend(reader string) (*backend, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, errCardTransport
	}
	readers, err := ctx.ListReaders()
	if err != nil || !slices.Contains(readers, reader) {
		if releaseErr := ctx.Release(); releaseErr != nil || err != nil && err != scard.ErrNoReadersAvailable {
			return nil, errCardTransport
		}
		return nil, errReaderNotFound
	}
	b := &backend{
		reader: reader,
		info:   backendInfo{Name: "pcsc", Share: "exclusive"},
		close:  func() error { return transportError(ctx.Release()) },
	}
	b.open = func() (piv.Card, error) {
		card, err := ctx.Connect(reader, scard.ShareExclusive, scard.ProtocolAny)
		if err != nil {
			return nil, errCardTransport
		}
		status, err := card.Status()
		if err != nil {
			_ = card.Disconnect(scard.LeaveCard)
			return nil, errCardTransport
		}
		switch status.ActiveProtocol {
		case scard.ProtocolT0:
			b.info.Protocol = "T=0"
		case scard.ProtocolT1:
			b.info.Protocol = "T=1"
		default:
			_ = card.Disconnect(scard.LeaveCard)
			return nil, errCardTransport
		}
		return &exclusiveCard{card: card}, nil
	}
	return b, nil
}

// The SDK Context uses shared connections. Qualification requires exclusive
// connections and performs one direct native exchange for each guarded APDU.
type exclusiveCard struct{ card *scard.Card }

func (c *exclusiveCard) Begin() error { return transportError(c.card.BeginTransaction()) }
func (c *exclusiveCard) End() error   { return transportError(c.card.EndTransaction(scard.LeaveCard)) }
func (c *exclusiveCard) Close() error { return transportError(c.card.Disconnect(scard.LeaveCard)) }

func (c *exclusiveCard) Transmit(command []byte) ([]byte, error) {
	response, err := c.card.Transmit(command)
	return response, transportError(err)
}

func (c *exclusiveCard) DirectAPDUResponses(transport any) bool { return c == transport }

func transportError(err error) error {
	if err != nil {
		return errCardTransport
	}
	return nil
}
