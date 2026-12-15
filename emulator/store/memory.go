package store

import (
	"context"
	"math"
	"slices"
	"sync"
)

// NewMemory creates a private in-memory repository.
func NewMemory() Repository {
	return &memory{entries: make(map[string]*memoryEntry)}
}

type memory struct {
	mu      sync.Mutex
	entries map[string]*memoryEntry
}

type memoryEntry struct {
	// The repository mutex guards leased. The current lease guards the snapshot.
	leased   bool
	revision uint64
	state    []byte
}

func (m *memory) List(ctx context.Context) ([]string, error) {
	m.mu.Lock()
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	ids := make([]string, 0, len(m.entries))
	for id := range m.entries {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	slices.Sort(ids)
	return ids, nil
}

func (m *memory) Create(ctx context.Context, id string, initial []byte) (Lease, Publication, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, err := m.lookup(ctx, id)
	switch {
	case err != nil:
		return nil, Publication{}, err
	case entry != nil:
		return nil, Publication{}, ErrExists
	case len(initial) > MaxStateBytes:
		return nil, Publication{}, ErrCorrupt
	}
	state := slices.Clone(initial)
	if err := ctx.Err(); err != nil {
		return nil, Publication{}, err
	}
	entry = &memoryEntry{leased: true, revision: 1, state: state}
	m.entries[id] = entry
	return &memoryLease{repo: m, id: id, entry: entry}, Publication{}, nil
}

func (m *memory) Open(ctx context.Context, id string) (Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, err := m.lookup(ctx, id)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, ErrNotFound
	}
	entry.leased = true
	return &memoryLease{repo: m, id: id, entry: entry}, nil
}

func (m *memory) Delete(ctx context.Context, id string) (Publication, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, err := m.lookup(ctx, id)
	if err != nil {
		return Publication{}, err
	}
	if entry == nil {
		return Publication{}, ErrNotFound
	}
	delete(m.entries, id)
	return Publication{}, nil
}

// lookup requires the repository mutex.
func (m *memory) lookup(ctx context.Context, id string) (*memoryEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validID(id) {
		return nil, ErrInvalidID
	}
	entry := m.entries[id]
	if entry != nil && entry.leased {
		return nil, ErrBusy
	}
	return entry, nil
}

type memoryLease struct {
	repo  *memory
	id    string
	mu    sync.Mutex
	entry *memoryEntry
}

func (l *memoryLease) ID() string { return l.id }

func (l *memoryLease) Load() (uint64, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entry == nil {
		return 0, nil, ErrClosed
	}
	return l.entry.revision, slices.Clone(l.entry.state), nil
}

func (l *memoryLease) Commit(expected uint64, next []byte) (uint64, Publication, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.entry == nil:
		return 0, Publication{}, ErrClosed
	case expected != l.entry.revision || expected == math.MaxUint64:
		return 0, Publication{}, ErrConflict
	case len(next) > MaxStateBytes:
		return 0, Publication{}, ErrCorrupt
	}
	l.entry.state = slices.Clone(next)
	l.entry.revision++
	return l.entry.revision, Publication{}, nil
}

func (l *memoryLease) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entry != nil {
		l.repo.mu.Lock()
		l.entry.leased = false
		l.entry = nil
		l.repo.mu.Unlock()
	}
	return nil
}
