package pcsc

import (
	"context"
	"errors"

	"github.com/ebfe/scard"
)

// Each cleanup attempt publishes its own result so waiters keep observing the
// same attempt when another caller requests a retry.
type cleanupResult struct {
	done      chan struct{}
	err       error
	completed bool
	retryable bool
}

func newCleanupResult() *cleanupResult {
	return &cleanupResult{done: make(chan struct{})}
}

// complete is called with the context mutex held. The result is immutable
// after done closes.
func (r *cleanupResult) complete(err error, retryable bool) {
	r.err = err
	r.completed = true
	r.retryable = retryable
	close(r.done)
}

func (r *cleanupResult) wait(ctx context.Context) error {
	select {
	case <-r.done:
		return r.err
	default:
	}
	select {
	case <-r.done:
		return r.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func mayStillOwnHandle(err error) bool {
	return err != nil && !errors.Is(err, scard.ErrInvalidHandle)
}
