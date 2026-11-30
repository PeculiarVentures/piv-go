package pcsc

import (
	"context"
	"errors"
	"sync"

	"github.com/ebfe/scard"
)

type contextHandle interface {
	ListReaders() ([]string, error)
	Connect(string, scard.ShareMode, scard.Protocol) (cardHandle, error)
	Release() error
}

type nativeContext struct{ *scard.Context }

func (c nativeContext) Connect(reader string, share scard.ShareMode, protocol scard.Protocol) (cardHandle, error) {
	return c.Context.Connect(reader, share, protocol)
}

// Context wraps scard.Context and provides methods for reader discovery
// and card connection. Value copies share the same context and cleanup state.
type Context struct {
	state *contextState
}

type contextState struct {
	ctx contextHandle

	// mu protects the lifecycle state of the context and its cards.
	mu               sync.Mutex
	pending          int
	cards            map[*cardState]struct{}
	releaseRequested bool
	releaseStarted   bool
	cardCleanupErrs  []error
	releaseResult    *cleanupResult
}

// NewContext establishes a new PC/SC context.
func NewContext() (*Context, error) {
	ctx, err := scard.EstablishContext()
	if err != nil {
		return nil, wrapError("establish context", err)
	}
	return &Context{state: &contextState{
		ctx:   nativeContext{ctx},
		cards: make(map[*cardState]struct{}),
	}}, nil
}

// ListReaders returns the names of all connected PC/SC readers.
func (c *Context) ListReaders() ([]string, error) {
	state := c.state
	if err := state.startOperation(); err != nil {
		return nil, err
	}
	readers, err := state.ctx.ListReaders()
	if err != nil {
		readers = nil
		err = wrapError("list readers", err)
	}
	if state.finishOperation(nil) {
		return nil, errors.Join(ErrContextReleased, err)
	}
	return readers, err
}

// Connect connects to a card in the named reader using the shared protocol.
func (c *Context) Connect(reader string) (*Card, error) {
	state := c.state
	if err := state.startOperation(); err != nil {
		return nil, err
	}
	handle, err := state.ctx.Connect(reader, scard.ShareShared, scard.ProtocolAny)
	if err != nil {
		err = wrapError("connect", err)
		if state.finishOperation(nil) {
			err = errors.Join(ErrContextReleased, err)
		}
		return nil, err
	}

	state.mu.Lock()
	if !state.releaseRequested {
		card := &cardState{card: handle, context: state}
		state.cards[card] = struct{}{}
		state.pending--
		state.mu.Unlock()
		return &Card{state: card}, nil
	}
	state.mu.Unlock()
	// Keep the context alive until the late handle has been disposed of.
	if err = handle.Disconnect(scard.LeaveCard); err != nil {
		err = wrapError("disconnect late connection", err)
	}
	state.finishOperation(err)
	return nil, errors.Join(ErrContextReleased, err)
}

// Release retires the context and its connections. When they are idle, it
// disconnects the cards and releases the context before returning any cleanup
// errors. In-flight native calls and active transactions defer cleanup. Use
// WaitReleased to obtain the result after deferred cleanup. Another Release
// retries a failed native release if the context handle may still be live.
func (c *Context) Release() error {
	state := c.state
	state.mu.Lock()
	if state.releaseRequested {
		result := state.releaseResult
		if result.retryable {
			state.releaseResult = newCleanupResult()
			state.mu.Unlock()
			return state.releaseNative()
		}
		// While an attempt is running, result.err is nil.
		err := result.err
		state.mu.Unlock()
		return err
	}
	state.releaseRequested = true
	if state.releaseResult == nil {
		state.releaseResult = newCleanupResult()
	}
	result := state.releaseResult
	idle := make([]*cardState, 0, len(state.cards))
	for card := range state.cards {
		if card.requestClose() {
			idle = append(idle, card)
		}
	}
	deferred := state.pending != 0 || len(idle) != len(state.cards)
	release := state.claimRelease()
	state.mu.Unlock()

	if release {
		return state.releaseNative()
	}
	if deferred {
		for _, card := range idle {
			go card.disconnect()
		}
		return nil
	}
	for _, card := range idle {
		_ = card.disconnect()
	}
	<-result.done
	return result.err
}

// WaitReleased waits for cleanup requested by Release and returns its result.
// It observes the cleanup attempt current when it is called, or the first
// attempt if none has been requested. The context limits only the wait.
func (c *Context) WaitReleased(ctx context.Context) error {
	state := c.state
	state.mu.Lock()
	if state.releaseResult == nil {
		state.releaseResult = newCleanupResult()
	}
	result := state.releaseResult
	state.mu.Unlock()
	return result.wait(ctx)
}

func (c *contextState) startOperation() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.releaseRequested {
		return ErrContextReleased
	}
	c.pending++
	return nil
}

func (c *contextState) finishOperation(disconnectErr error) bool {
	c.mu.Lock()
	if disconnectErr != nil {
		c.cardCleanupErrs = append(c.cardCleanupErrs, disconnectErr)
	}
	c.pending--
	released := c.releaseRequested
	release := c.claimRelease()
	c.mu.Unlock()
	if release {
		_ = c.releaseNative()
	}
	return released
}

func (c *contextState) cardClosed(card *cardState, nativeErr error) error {
	var err error
	if nativeErr != nil {
		err = wrapError("disconnect", nativeErr)
	}
	c.mu.Lock()
	if card.lateEndErr != nil {
		err = errors.Join(card.lateEndErr, err)
	}
	retryable := !c.releaseRequested && mayStillOwnHandle(nativeErr)
	card.disconnecting = false
	card.closeResult.complete(err, retryable)
	if !retryable {
		delete(c.cards, card)
	}
	if c.releaseRequested && err != nil {
		c.cardCleanupErrs = append(c.cardCleanupErrs, err)
	}
	release := c.claimRelease()
	c.mu.Unlock()
	if release {
		_ = c.releaseNative()
	}
	return err
}

// claimRelease is called with c.mu held.
func (c *contextState) claimRelease() bool {
	if c.releaseStarted || !c.releaseRequested || c.pending != 0 || len(c.cards) != 0 {
		return false
	}
	c.releaseStarted = true
	return true
}

func (c *contextState) releaseNative() error {
	nativeErr := c.ctx.Release()
	var releaseErr error
	if nativeErr != nil {
		releaseErr = wrapError("release context", nativeErr)
	}
	retryable := mayStillOwnHandle(nativeErr)
	c.mu.Lock()
	if len(c.cardCleanupErrs) != 0 {
		releaseErr = errors.Join(append(c.cardCleanupErrs, releaseErr)...)
	}
	if !retryable {
		c.cardCleanupErrs = nil
	}
	c.releaseResult.complete(releaseErr, retryable)
	c.mu.Unlock()
	return releaseErr
}
