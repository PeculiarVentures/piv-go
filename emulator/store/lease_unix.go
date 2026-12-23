//go:build (linux && !android) || (darwin && !ios)

package store

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"sync"
	"syscall"
)

type dirLease struct {
	repo *Dir
	id   string
	file *os.File

	mu       sync.Mutex
	closed   bool
	closeErr error
	unknown  bool
}

func (l *dirLease) name() string { return l.id + ".json" }

func (l *dirLease) acquire(ctx context.Context) error {
	if !validID(l.id) {
		return ErrInvalidID
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	lock, err := l.repo.openFile(l.id+".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return err
	}
	l.file = lock
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return ErrBusy
	}
	return err
}

func (l *dirLease) ID() string { return l.id }

func (l *dirLease) usable() error {
	switch {
	case l.closed:
		return ErrClosed
	case l.unknown:
		return ErrCommitUnknown
	}
	return nil
}

func (l *dirLease) Load() (uint64, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return 0, nil, err
	}
	r, err := l.repo.read(l.id)
	if err != nil {
		return 0, nil, err
	}
	return r.Revision, r.State, nil
}

func (l *dirLease) Commit(expected uint64, next []byte) (uint64, Publication, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return 0, Publication{}, err
	}
	current, err := l.repo.read(l.id)
	if err != nil {
		return 0, Publication{}, err
	}
	if expected != current.Revision || expected == math.MaxUint64 {
		return 0, Publication{}, ErrConflict
	}
	if len(next) > MaxStateBytes {
		return 0, Publication{}, ErrCorrupt
	}
	nextRevision := expected + 1
	status, err := l.repo.publish(context.Background(), current, newRecord(l.id, nextRevision, next))
	if err != nil {
		l.unknown = errors.Is(err, ErrCommitUnknown)
		return 0, Publication{}, err
	}
	return nextRevision, status, nil
}

func (l *dirLease) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		if l.file != nil {
			// Closing the only descriptor for the lock releases flock.
			l.closeErr = l.file.Close()
		}
		l.closeErr = errors.Join(l.closeErr, l.repo.release())
	}
	return l.closeErr
}

func (d *Dir) read(id string) (*record, error) {
	file, err := d.openFile(id+".json", os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return decodeRecord(file, id)
}

func (d *Dir) publish(ctx context.Context, previous, next *record) (Publication, error) {
	if err := ctx.Err(); err != nil {
		return Publication{}, err
	}
	payload, err := json.Marshal(next)
	if err != nil {
		return Publication{}, err
	}
	temp := "." + next.ID + "." + rand.Text() + ".tmp"
	file, err := d.openFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return Publication{}, err
	}
	defer d.root.Remove(temp)
	defer file.Close()

	n, err := d.ops.write(file, payload)
	if err == nil && n != len(payload) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = d.ops.syncFile(file)
	}
	if err := errors.Join(err, d.ops.close(file)); err != nil {
		return Publication{}, err
	}
	if err := ctx.Err(); err != nil {
		return Publication{}, err
	}
	err = d.ops.rename(temp, next.ID+".json")
	return d.finishPublication(next.ID, previous, next, err)
}

func (d *Dir) finishPublication(id string, previous, next *record, publishErr error) (Publication, error) {
	if publishErr != nil {
		actual, err := d.read(id)
		if errors.Is(err, ErrNotFound) {
			err = nil
		}
		switch {
		case err != nil:
			return Publication{}, ErrCommitUnknown
		case sameRecord(actual, next):
			// The change was published despite the reported error.
		case sameRecord(actual, previous):
			return Publication{}, publishErr
		default:
			return Publication{}, ErrCommitUnknown
		}
	}
	return Publication{DurabilityDegraded: d.ops.syncDir() != nil}, nil
}

func sameRecord(a, b *record) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ID == b.ID && a.Revision == b.Revision && a.Checksum == b.Checksum
}
