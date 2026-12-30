//go:build windows || (cgo && (darwin || linux))

package qualification

import (
	"slices"

	"github.com/PeculiarVentures/piv-go/piv"
	"github.com/ebfe/scard"
)

func Readers() ([]string, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, ErrTransport
	}
	readers, err := ctx.ListReaders()
	releaseErr := ctx.Release()
	if err == scard.ErrNoReadersAvailable && releaseErr == nil {
		return nil, nil
	}
	if err != nil || releaseErr != nil {
		return nil, ErrTransport
	}
	slices.Sort(readers)
	return readers, nil
}

func OpenReader(reader string) (*Reader, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, ErrTransport
	}
	readers, err := ctx.ListReaders()
	if err != nil || !slices.Contains(readers, reader) {
		if releaseErr := ctx.Release(); releaseErr != nil || err != nil && err != scard.ErrNoReadersAvailable {
			return nil, ErrTransport
		}
		return nil, ErrReaderNotFound
	}
	b := &Reader{
		Info:  Backend{Name: "pcsc", Share: "exclusive"},
		Close: func() error { return transportError(ctx.Release()) },
	}
	b.Connect = func() (piv.Card, error) {
		card, err := ctx.Connect(reader, scard.ShareExclusive, scard.ProtocolAny)
		if err != nil {
			return nil, ErrTransport
		}
		status, err := card.Status()
		if err != nil {
			_ = card.Disconnect(scard.LeaveCard)
			return nil, ErrTransport
		}
		switch status.ActiveProtocol {
		case scard.ProtocolT0:
			b.Info.Protocol = "T=0"
		case scard.ProtocolT1:
			b.Info.Protocol = "T=1"
		default:
			_ = card.Disconnect(scard.LeaveCard)
			return nil, ErrTransport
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

func (c *exclusiveCard) ResetClose() error { return transportError(c.card.Disconnect(scard.ResetCard)) }
func (c *exclusiveCard) Transmit(command []byte) ([]byte, error) {
	response, err := c.card.Transmit(command)
	return response, transportError(err)
}

func (c *exclusiveCard) DirectAPDUResponses(transport any) bool { return c == transport }

func transportError(err error) error {
	if err != nil {
		return ErrTransport
	}
	return nil
}
