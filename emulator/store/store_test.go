package store

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"sync"
	"testing"
)

func TestMemoryContract(t *testing.T) {
	repo := NewMemory()
	checkRepository(t, repo)

	other := NewMemory()
	a := create(t, repo, "private", []byte("a"))
	defer a.Close()
	b := create(t, other, "private", []byte("b"))
	defer b.Close()
	checkLoad(t, b, 1, "b")
	checkLoad(t, a, 1, "a")
	a.(*memoryLease).entry.revision = math.MaxUint64
	_, _, err := a.Commit(math.MaxUint64, nil)
	checkError(t, err, ErrConflict)
	checkLoad(t, a, math.MaxUint64, "a")
}

func checkRepository(t *testing.T, repo Repository) {
	t.Helper()
	ctx := context.Background()
	initial := []byte("initial")
	z := create(t, repo, "z", initial)
	defer z.Close()
	initial[0] = 'X'
	if z.ID() != "z" {
		t.Fatal("lease ID must identify the instance")
	}
	checkLoad(t, z, 1, "initial")
	_, loaded, err := z.Load()
	checkError(t, err, nil)
	loaded[0] = 'X'
	checkLoad(t, z, 1, "initial")
	a := create(t, repo, "a", nil)
	defer a.Close()

	ids, err := repo.List(ctx)
	checkError(t, err, nil)
	if !slices.Equal(ids, []string{"a", "z"}) {
		t.Fatalf("List = %v", ids)
	}
	for _, id := range []string{"", "-a", "..", "../z", "A", "а", string(bytes.Repeat([]byte{'a'}, 64))} {
		_, _, err := repo.Create(ctx, id, nil)
		checkError(t, err, ErrInvalidID)
		_, err = repo.Open(ctx, id)
		checkError(t, err, ErrInvalidID)
		_, err = repo.Delete(ctx, id)
		checkError(t, err, ErrInvalidID)
	}
	_, err = repo.Open(ctx, "missing")
	checkError(t, err, ErrNotFound)
	_, err = repo.Delete(ctx, "missing")
	checkError(t, err, ErrNotFound)
	_, err = repo.Open(ctx, "z")
	checkError(t, err, ErrBusy)
	_, _, err = repo.Create(ctx, "z", nil)
	checkError(t, err, ErrBusy)
	_, err = repo.Delete(ctx, "z")
	checkError(t, err, ErrBusy)

	next := []byte("change")
	revision, status, err := z.Commit(1, next)
	checkError(t, err, nil)
	if revision != 2 || status.DurabilityDegraded {
		t.Fatalf("Commit = %d, %+v", revision, status)
	}
	next[0] = 'X'
	_, _, err = z.Commit(1, next)
	checkError(t, err, ErrConflict)
	checkLoad(t, z, 2, "change")
	checkError(t, z.Close(), nil)
	checkError(t, z.Close(), nil)
	_, _, err = z.Load()
	checkError(t, err, ErrClosed)
	_, _, err = z.Commit(2, nil)
	checkError(t, err, ErrClosed)
	_, _, err = repo.Create(ctx, "z", nil)
	checkError(t, err, ErrExists)
	z, err = repo.Open(ctx, "z")
	checkError(t, err, nil)
	defer z.Close()
	checkLoad(t, z, 2, "change")
	checkError(t, z.Close(), nil)
	_, err = repo.Delete(ctx, "z")
	checkError(t, err, nil)
	_, err = repo.Open(ctx, "z")
	checkError(t, err, ErrNotFound)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = repo.List(cancelled)
	checkError(t, err, context.Canceled)
	_, err = repo.Open(cancelled, "a")
	checkError(t, err, context.Canceled)
	_, err = repo.Delete(cancelled, "a")
	checkError(t, err, context.Canceled)
	_, _, err = repo.Create(cancelled, "cancelled", nil)
	checkError(t, err, context.Canceled)

	maximum := make([]byte, MaxStateBytes+1)
	_, _, err = repo.Create(ctx, "oversized", maximum)
	checkError(t, err, ErrCorrupt)
	_, _, err = a.Commit(1, maximum)
	checkError(t, err, ErrCorrupt)
	b := create(t, repo, "limit", maximum[:MaxStateBytes])
	defer b.Close()
	_, loaded, err = b.Load()
	checkError(t, err, nil)
	if len(loaded) != MaxStateBytes {
		t.Fatalf("maximum state rounded to %d", len(loaded))
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Go(func() {
			_, _, err := a.Commit(1, nil)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	var successes int
	for err := range errs {
		if err == nil {
			successes++
		} else {
			checkError(t, err, ErrConflict)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent Commit successes = %d", successes)
	}
}

func create(t *testing.T, repo Repository, id string, state []byte) Lease {
	t.Helper()
	l, status, err := repo.Create(context.Background(), id, state)
	checkError(t, err, nil)
	if status.DurabilityDegraded {
		t.Fatal("Create unexpectedly reported degraded durability")
	}
	return l
}

func checkLoad(t *testing.T, lease Lease, wantRevision uint64, wantState string) {
	t.Helper()
	revision, state, err := lease.Load()
	checkError(t, err, nil)
	if revision != wantRevision || string(state) != wantState {
		t.Fatalf("snapshot mismatch at revision %d, want revision %d", revision, wantRevision)
	}
}

func checkError(t *testing.T, err, expected error) {
	t.Helper()
	if !errors.Is(err, expected) {
		t.Fatalf("error = %v, want %v", err, expected)
	}
}
