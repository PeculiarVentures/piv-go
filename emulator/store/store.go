// Package store provides experimental repositories for emulator instances.
// The stored snapshots are opaque to the repository.
package store

import (
	"context"
	"errors"
)

// MaxStateBytes is the maximum size of an unencoded snapshot.
const MaxStateBytes = 1 << 20

var (
	ErrInvalidID           = errors.New("store: invalid instance ID")
	ErrExists              = errors.New("store: instance already exists")
	ErrNotFound            = errors.New("store: instance not found")
	ErrBusy                = errors.New("store: instance is busy")
	ErrClosed              = errors.New("store: handle is closed")
	ErrConflict            = errors.New("store: revision conflict or overflow")
	ErrCorrupt             = errors.New("store: corrupt snapshot")
	ErrUnsupportedVersion  = errors.New("store: unsupported snapshot version")
	ErrUnsafeStorage       = errors.New("store: unsafe storage")
	ErrUnsupportedPlatform = errors.New("store: file storage is unsupported on this platform")
	ErrCommitUnknown       = errors.New("store: publication outcome unknown")
)

// Repository stores instances and grants exclusive access to them.
type Repository interface {
	List(ctx context.Context) ([]string, error)
	Create(ctx context.Context, id string, initial []byte) (Lease, Publication, error)
	Open(ctx context.Context, id string) (Lease, error)
	Delete(ctx context.Context, id string) (Publication, error)
}

// Lease grants exclusive access to an instance until Close.
type Lease interface {
	ID() string
	Load() (revision uint64, state []byte, err error)
	Commit(expected uint64, next []byte) (revision uint64, status Publication, err error)
	Close() error
}

// Publication reports the durability of a successful change.
type Publication struct {
	// DurabilityDegraded reports a failure to sync the directory after publication.
	DurabilityDegraded bool
}

func validID(id string) bool {
	if len(id) < 1 || len(id) > 63 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && (c != '-' || i == 0) {
			return false
		}
	}
	return true
}
