package piv

import (
	"context"
	"errors"
	"sync"
)

// ConnectionCoordinator serializes work on one card connection. Pass the same
// coordinator to clients using that connection, including through different
// Card wrappers. Use a separate coordinator for each independent connection.
// The zero value is ready to use. A coordinator must not be copied after first use.
type ConnectionCoordinator struct {
	once sync.Once
	gate chan struct{}
}

// WithExclusive runs fn with exclusive access to the connection, without
// starting a card transaction. It is intended for direct transport operations
// such as closing the card and releasing its context. Use Client.WithTransaction
// with an empty callback for a transaction-based liveness check. For PIV
// command sequences, use the scoped client supplied by Client.WithTransaction.
// fn must not acquire the same coordinator. Acquire it before locks used by
// the card transport. The context bounds acquisition.
func (c *ConnectionCoordinator) WithExclusive(ctx context.Context, fn func() error) error {
	if c == nil || ctx == nil || fn == nil {
		return errors.New("piv: connection coordinator, context and callback are required")
	}
	if err := c.acquire(ctx); err != nil {
		return err
	}
	defer c.release()
	return fn()
}

func (c *ConnectionCoordinator) acquire(ctx context.Context) error {
	c.once.Do(func() { c.gate = make(chan struct{}, 1) })
	select {
	case c.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			c.release()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *ConnectionCoordinator) release() { <-c.gate }
