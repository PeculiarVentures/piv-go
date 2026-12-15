//go:build (!linux || android) && (!darwin || ios)

package store

import "context"

// Dir is a file repository, unavailable on this platform.
type Dir struct{}

// OpenDir reports that file repositories are unsupported on this platform.
func OpenDir(string) (*Dir, error) { return nil, ErrUnsupportedPlatform }

func (*Dir) List(context.Context) ([]string, error) { return nil, ErrUnsupportedPlatform }

func (*Dir) Create(context.Context, string, []byte) (Lease, Publication, error) {
	return nil, Publication{}, ErrUnsupportedPlatform
}

func (*Dir) Open(context.Context, string) (Lease, error) { return nil, ErrUnsupportedPlatform }

func (*Dir) Delete(context.Context, string) (Publication, error) {
	return Publication{}, ErrUnsupportedPlatform
}

func (*Dir) Close() error { return ErrUnsupportedPlatform }
