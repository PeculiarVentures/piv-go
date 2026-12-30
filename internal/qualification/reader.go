package qualification

import (
	"errors"

	"github.com/PeculiarVentures/piv-go/piv"
)

var (
	ErrTransport       = errors.New("card transport failed")
	ErrReaderNotFound  = errors.New("the specified PC/SC reader was not found")
	ErrPCSCUnavailable = errors.New("PC/SC is unavailable in this build")
)

type Reader struct {
	Info    Backend
	Close   func() error
	Connect func() (piv.Card, error)
}
