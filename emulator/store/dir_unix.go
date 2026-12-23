//go:build (linux && !android) || (darwin && !ios)

package store

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// Dir is a file repository on a local filesystem.
type Dir struct {
	root *os.Root
	dir  *os.File
	ops  dirOps

	mu       sync.Mutex
	users    int
	closed   bool
	closeErr error
}

type dirOps struct {
	write    func(*os.File, []byte) (int, error)
	syncFile func(*os.File) error
	close    func(*os.File) error
	rename   func(string, string) error
	remove   func(string) error
	syncDir  func() error
}

// OpenDir opens or creates a private repository directory.
func OpenDir(path string) (*Dir, error) {
	if path == "" {
		return nil, ErrUnsafeStorage
	}
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || !privateFile(info, 0700) {
		return nil, ErrUnsafeStorage
	}

	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	actual, err := dir.Stat()
	if err == nil && (!actual.IsDir() || !privateFile(actual, 0700) || !os.SameFile(info, actual)) {
		err = ErrUnsafeStorage
	}
	if err != nil {
		_ = dir.Close()
		_ = root.Close()
		return nil, err
	}
	return &Dir{root: root, dir: dir, ops: dirOps{
		write: (*os.File).Write, syncFile: (*os.File).Sync, close: (*os.File).Close,
		rename: root.Rename, remove: root.Remove, syncDir: dir.Sync,
	}}, nil
}

func privateFile(info fs.FileInfo, allowed fs.FileMode) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) &&
		info.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky)&^allowed == 0
}

func (d *Dir) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.closed || d.root == nil {
		return ErrClosed
	}
	d.users++
	return nil
}

func (d *Dir) release() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.users--
	if d.closed && d.users == 0 {
		return d.closeFiles()
	}
	return nil
}

func (d *Dir) closeFiles() error {
	return errors.Join(d.dir.Close(), d.root.Close())
}

// Close stops accepting repository requests. Active leases remain usable.
func (d *Dir) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		if d.root != nil && d.users == 0 {
			d.closeErr = d.closeFiles()
		}
	}
	return d.closeErr
}

// List returns the sorted IDs of published snapshots, including leased ones.
func (d *Dir) List(ctx context.Context) ([]string, error) {
	if err := d.acquire(ctx); err != nil {
		return nil, err
	}
	defer d.release()
	dir, err := d.root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()

	ids := []string{}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := dir.ReadDir(128)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			id, ok := strings.CutSuffix(entry.Name(), ".json")
			if !ok || !validID(id) {
				continue
			}
			if _, err := d.statFile(entry.Name()); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				return nil, err
			}
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func (d *Dir) statFile(name string) (fs.FileInfo, error) {
	info, err := d.root.Lstat(name)
	if err == nil && (!info.Mode().IsRegular() || !privateFile(info, 0600)) {
		err = ErrUnsafeStorage
	}
	return info, err
}

func (d *Dir) openFile(name string, flags int) (*os.File, error) {
	before, err := d.statFile(name)
	if err != nil && (flags&os.O_CREATE == 0 || !errors.Is(err, fs.ErrNotExist)) {
		return nil, err
	}
	file, err := d.root.OpenFile(name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if errors.Is(err, syscall.ELOOP) {
		return nil, ErrUnsafeStorage
	}
	if err != nil {
		return nil, err
	}
	actual, err := file.Stat()
	if err == nil && (!actual.Mode().IsRegular() || !privateFile(actual, 0600) ||
		(before != nil && !os.SameFile(before, actual))) {
		err = ErrUnsafeStorage
	}
	if err == nil {
		var after fs.FileInfo
		after, err = d.statFile(name)
		if err == nil && !os.SameFile(after, actual) {
			err = ErrUnsafeStorage
		}
	}
	if err != nil {
		_ = file.Close()
		if flags&(os.O_CREATE|os.O_EXCL) == os.O_CREATE|os.O_EXCL {
			_ = d.root.Remove(name)
		}
		return nil, err
	}
	return file, nil
}

func (d *Dir) lock(ctx context.Context, id string) (*dirLease, error) {
	if err := d.acquire(ctx); err != nil {
		return nil, err
	}
	lease := &dirLease{repo: d, id: id}
	if err := lease.acquire(ctx); err != nil {
		_ = lease.Close()
		return nil, err
	}
	d.removeAbandonedSnapshots(id)
	return lease, nil
}

// A publisher holds the same instance lock throughout its temporary file's
// lifetime. Once this lease is acquired, matching files are abandoned.
func (d *Dir) removeAbandonedSnapshots(id string) {
	directory, err := d.root.Open(".")
	if err != nil {
		return
	}
	defer directory.Close()
	prefix := "." + id + "."
	for {
		entries, readErr := directory.ReadDir(128)
		for _, entry := range entries {
			name := entry.Name()
			part, hasPrefix := strings.CutPrefix(name, prefix)
			token, hasSuffix := strings.CutSuffix(part, ".tmp")
			if !hasPrefix || !hasSuffix || !snapshotToken(token) {
				continue
			}
			if _, err := d.statFile(name); err == nil {
				_ = d.root.Remove(name)
			}
		}
		if readErr != nil {
			return
		}
	}
}

func snapshotToken(token string) bool {
	// rand.Text uses at least 26 characters from the base32 alphabet.
	if len(token) < 26 {
		return false
	}
	for i := range len(token) {
		ch := token[i]
		if (ch < 'A' || ch > 'Z') && (ch < '2' || ch > '7') {
			return false
		}
	}
	return true
}

// Create publishes a revision-one snapshot and returns its exclusive lease.
func (d *Dir) Create(ctx context.Context, id string, initial []byte) (Lease, Publication, error) {
	l, err := d.lock(ctx, id)
	if err != nil {
		return nil, Publication{}, err
	}
	_, err = d.statFile(l.name())
	switch {
	case err == nil:
		err = ErrExists
	case errors.Is(err, fs.ErrNotExist):
		if len(initial) > MaxStateBytes {
			err = ErrCorrupt
		} else {
			var status Publication
			status, err = d.publish(ctx, nil, newRecord(id, 1, initial))
			if err == nil {
				return l, status, nil
			}
		}
	}
	_ = l.Close()
	return nil, Publication{}, err
}

// Open acquires a lease for an existing, valid snapshot.
func (d *Dir) Open(ctx context.Context, id string) (Lease, error) {
	l, err := d.lock(ctx, id)
	if err != nil {
		return nil, err
	}
	if _, err := d.read(id); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// Delete removes a published snapshot under its instance lock.
func (d *Dir) Delete(ctx context.Context, id string) (Publication, error) {
	l, err := d.lock(ctx, id)
	if err != nil {
		return Publication{}, err
	}
	defer l.Close()
	current, err := d.read(id)
	if err != nil {
		return Publication{}, err
	}
	if err := ctx.Err(); err != nil {
		return Publication{}, err
	}
	return d.finishPublication(id, current, nil, d.ops.remove(l.name()))
}
