//go:build !windows && (!cgo || (!darwin && !linux))

package qualification

func Readers() ([]string, error)         { return nil, ErrPCSCUnavailable }
func OpenReader(string) (*Reader, error) { return nil, ErrPCSCUnavailable }
