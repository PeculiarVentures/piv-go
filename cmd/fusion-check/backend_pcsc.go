//go:build windows || (cgo && (darwin || linux))

package main

import (
	"github.com/PeculiarVentures/piv-go/internal/qualification"
	"github.com/PeculiarVentures/piv-go/piv"
)

func listPCSCReaders() ([]string, error) { return qualification.Readers() }
func physicalBackend(reader string) (*backend, error) {
	p, err := qualification.OpenReader(reader)
	if err == qualification.ErrReaderNotFound {
		return nil, errReaderNotFound
	}
	if err != nil {
		return nil, errCardTransport
	}
	b := &backend{reader: reader, info: p.Info, close: p.Close}
	b.open = func() (piv.Card, error) {
		card, err := p.Connect()
		b.info = p.Info
		return card, err
	}
	return b, nil
}
