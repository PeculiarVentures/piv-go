package pcsc

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
	"weak"

	"github.com/ebfe/scard"
)

type testContextHandle struct {
	events        chan string
	list          func() ([]string, error)
	connect       func(string) (cardHandle, error)
	finishRelease chan struct{}
	releaseErr    error
}

func (h *testContextHandle) ListReaders() ([]string, error) { return h.list() }

func (h *testContextHandle) Connect(reader string, _ scard.ShareMode, _ scard.Protocol) (cardHandle, error) {
	return h.connect(reader)
}

func (h *testContextHandle) Release() error {
	h.events <- "release"
	if h.finishRelease != nil {
		<-h.finishRelease
	}
	return h.releaseErr
}

type testCardHandle struct {
	started        chan struct{}
	finishBegin    chan struct{}
	finishEnd      chan struct{}
	finishTransmit chan struct{}
	finishClose    chan struct{}
	beginErr       error
	endErr         error
	transmitErr    error
	closeErr       error
	events         chan string
}

func (h *testCardHandle) BeginTransaction() error {
	if h.started != nil {
		close(h.started)
	}
	if h.finishBegin != nil {
		<-h.finishBegin
	}
	return h.beginErr
}

func (h *testCardHandle) EndTransaction(scard.Disposition) error {
	h.events <- "end"
	if h.finishEnd != nil {
		<-h.finishEnd
	}
	return h.endErr
}

func (h *testCardHandle) Disconnect(scard.Disposition) error {
	h.events <- "disconnect"
	if h.finishClose != nil {
		<-h.finishClose
	}
	return h.closeErr
}

func (h *testCardHandle) Transmit([]byte) ([]byte, error) {
	h.events <- "transmit"
	if h.finishTransmit != nil {
		<-h.finishTransmit
	}
	if h.transmitErr != nil {
		return nil, h.transmitErr
	}
	return []byte{0x90, 0x00}, nil
}

func newTestContext(native *testContextHandle) *Context {
	return &Context{state: &contextState{ctx: native, cards: make(map[*cardState]struct{})}}
}

func newTestConnectedCard(t *testing.T, handle *testCardHandle) (*Context, *Card) {
	t.Helper()
	resource := newTestContext(&testContextHandle{events: handle.events, connect: func(string) (cardHandle, error) { return handle, nil }})
	return resource, connectTestCard(t, resource, "test reader")
}

func connectTestCard(t *testing.T, resource *Context, reader string) *Card {
	t.Helper()
	card, err := resource.Connect(reader)
	if err != nil {
		t.Fatal(err)
	}
	return card
}

func runAsync[T any](fn func() T) <-chan T {
	result := make(chan T, 1)
	go func() { result <- fn() }()
	return result
}

func waitFor[T any](t *testing.T, value <-chan T) T {
	t.Helper()
	select {
	case result := <-value:
		return result
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for card operation")
		var zero T
		return zero
	}
}

func TestBeginContextRetiresPendingCardAndDefersCleanup(t *testing.T) {
	for _, tc := range []struct {
		name     string
		beginErr error
	}{
		{"late success", nil},
		{"native rejection", errors.New("reader removed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := make(chan string, 10)
			handle := &testCardHandle{
				started:     make(chan struct{}),
				finishBegin: make(chan struct{}),
				finishEnd:   make(chan struct{}),
				beginErr:    tc.beginErr,
				events:      events,
			}
			resource, card := newTestConnectedCard(t, handle)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := runAsync(func() error { return card.BeginContext(ctx) })
			waitFor(t, handle.started)
			cancel()
			if err := waitFor(t, result); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrCardRetired) {
				t.Fatalf("BeginContext = %v, want cancellation and retired card", err)
			}
			if _, err := card.Transmit(nil); !errors.Is(err, ErrCardRetired) {
				t.Fatalf("retired card accepted transmit: %v", err)
			}
			if err := card.Begin(); !errors.Is(err, ErrCardRetired) {
				t.Fatalf("retired card accepted begin: %v", err)
			}
			if err := card.End(); !errors.Is(err, ErrCardRetired) {
				t.Fatalf("retired card accepted end: %v", err)
			}

			requested := runAsync(func() error { return errors.Join(card.Close(), resource.Release()) })
			if err := waitFor(t, requested); err != nil {
				t.Fatalf("requesting deferred cleanup: %v", err)
			}
			requireNoEvents(t, events)
			close(handle.finishBegin)
			if tc.beginErr == nil {
				requireEvents(t, events, "end")
				requireNoEvents(t, events)
				close(handle.finishEnd)
			}
			requireEvents(t, events, "disconnect", "release")
			if err := errors.Join(card.Close(), resource.Release()); err != nil {
				t.Fatalf("repeating cleanup: %v", err)
			}
			requireNoEvents(t, events)
		})
	}
}

type observedDoneContext struct {
	context.Context
	checked chan struct{}
}

func (c observedDoneContext) Done() <-chan struct{} {
	done := c.Context.Done()
	select {
	case c.checked <- struct{}{}:
	default:
	}
	return done
}

func TestBeginContextCancelBeforeReservationLeavesCardUsable(t *testing.T) {
	events := make(chan string, 10)
	handle := &testCardHandle{events: events, started: make(chan struct{})}
	resource, card := newTestConnectedCard(t, handle)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	observed := observedDoneContext{Context: ctx, checked: make(chan struct{}, 1)}

	result := func() <-chan error {
		resource.state.mu.Lock()
		defer resource.state.mu.Unlock()
		pending := runAsync(func() error { return card.BeginContext(observed) })
		// The caller has obtained the cancellation channel without reserving the card.
		waitFor(t, observed.checked)
		cancel()
		return pending
	}()
	if err := waitFor(t, result); err != context.Canceled {
		t.Fatalf("BeginContext = %v, want unwrapped cancellation before reservation", err)
	}
	select {
	case <-handle.started:
		t.Fatal("canceled acquisition called native Begin")
	default:
	}
	if err := waitFor(t, runAsync(card.Begin)); err != nil {
		t.Fatalf("Begin after cancellation before reservation: %v", err)
	}
	waitFor(t, handle.started)
	if err := errors.Join(card.End(), resource.Release()); err != nil {
		t.Fatal(err)
	}
	requireEvents(t, events, "end", "disconnect", "release")
}

type reentrantBeginContext struct {
	context.Context
	check func()
}

func (c reentrantBeginContext) Done() <-chan struct{} {
	c.check()
	return c.Context.Done()
}

func (c reentrantBeginContext) Err() error {
	c.check()
	return c.Context.Err()
}

func TestBeginContextCallsContextMethodsOutsideLifecycleLock(t *testing.T) {
	events := make(chan string, 10)
	resource, card := newTestConnectedCard(t, &testCardHandle{events: events})
	check := func() { _ = card.End() }
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	ctx := reentrantBeginContext{Context: canceled, check: check}
	if err := waitFor(t, runAsync(func() error { return card.BeginContext(ctx) })); err != context.Canceled {
		t.Fatalf("BeginContext with canceled context = %v, want cancellation", err)
	}
	live := reentrantBeginContext{Context: t.Context(), check: check}
	if err := waitFor(t, runAsync(func() error { return card.BeginContext(live) })); err != nil {
		t.Fatalf("BeginContext: %v", err)
	}
	if err := errors.Join(card.End(), resource.Release()); err != nil {
		t.Fatal(err)
	}
	requireEvents(t, events, "end", "disconnect", "release")
}

type beginTestValueKey struct{}

func cancelBeginWithValue(t *testing.T, card *Card, started <-chan struct{}) weak.Pointer[[64]byte] {
	t.Helper()
	value := new([64]byte)
	ref := weak.Make(value)
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), beginTestValueKey{}, value))
	defer cancel()
	result := runAsync(func() error { return card.BeginContext(ctx) })
	waitFor(t, started)
	cancel()
	if err := waitFor(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("BeginContext = %v, want cancellation", err)
	}
	return ref
}

func TestCanceledBeginWorkerReleasesContextValues(t *testing.T) {
	events := make(chan string, 10)
	handle := &testCardHandle{events: events, started: make(chan struct{}), finishBegin: make(chan struct{})}
	resource, card := newTestConnectedCard(t, handle)
	ref := cancelBeginWithValue(t, card, handle.started)
	if err := resource.Release(); err != nil {
		t.Error(err)
	}
	for range 5 {
		runtime.GC()
		if ref.Value() == nil {
			break
		}
	}
	if ref.Value() != nil {
		t.Error("blocked native Begin retained a value from the canceled context")
	}
	requireNoEvents(t, events)
	close(handle.finishBegin)
	requireEvents(t, events, "end", "disconnect", "release")
	if err := waitFor(t, runAsync(func() error { return resource.WaitReleased(t.Context()) })); err != nil {
		t.Fatal(err)
	}
}

func TestBeginContextDeadlineAfterReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := make(chan string, 10)
		handle := &testCardHandle{events: events, started: make(chan struct{}), finishBegin: make(chan struct{})}
		resource, card := newTestConnectedCard(t, handle)
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		result := runAsync(func() error { return card.BeginContext(ctx) })
		waitFor(t, handle.started)
		if err := waitFor(t, result); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrCardRetired) {
			t.Errorf("BeginContext = %v, want deadline exceeded and retired card", err)
		}
		if err := resource.Release(); err != nil {
			t.Error(err)
		}
		close(handle.finishBegin)
		requireEvents(t, events, "end", "disconnect", "release")
		if err := resource.WaitReleased(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestBeginContextTransfersSuccessfulTransactionToCaller(t *testing.T) {
	events := make(chan string, 10)
	resource, card := newTestConnectedCard(t, &testCardHandle{events: events})
	if err := card.End(); !errors.Is(err, ErrNoTransaction) {
		t.Fatalf("End before Begin = %v, want ErrNoTransaction", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := card.BeginContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("BeginContext with a canceled context = %v, want cancellation", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	if err := card.BeginContext(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	if _, err := card.Transmit(nil); err != nil {
		t.Fatal(err)
	}
	if err := card.End(); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(card.Close(), resource.Release()); err != nil {
		t.Fatal(err)
	}
	requireEvents(t, events, "transmit", "end", "disconnect", "release")
	requireNoEvents(t, events)
}

func TestContextReleaseRequestedDuringBeginEndsTransactionFirst(t *testing.T) {
	events := make(chan string, 10)
	handle := &testCardHandle{started: make(chan struct{}), finishBegin: make(chan struct{}), finishEnd: make(chan struct{}), events: events}
	resource, card := newTestConnectedCard(t, handle)
	result := runAsync(card.Begin)
	waitFor(t, handle.started)
	if err := waitFor(t, runAsync(resource.Release)); err != nil {
		t.Fatal(err)
	}
	requireNoEvents(t, events)
	close(handle.finishBegin)
	requireEvents(t, events, "end")
	requireNoEvents(t, events)
	close(handle.finishEnd)
	requireEvents(t, events, "disconnect", "release")
	if err := waitFor(t, result); !errors.Is(err, ErrCardRetired) {
		t.Fatalf("begin returned a transaction on a released context: %v", err)
	}
}

func TestBeginContextCompletesWhileShutdownCleansUpLateTransaction(t *testing.T) {
	for _, blocked := range []string{"end", "disconnect"} {
		t.Run(blocked, func(t *testing.T) {
			events := make(chan string, 10)
			handle := &testCardHandle{
				started:     make(chan struct{}),
				finishBegin: make(chan struct{}),
				finishEnd:   make(chan struct{}),
				finishClose: make(chan struct{}),
				events:      events,
			}
			resource, card := newTestConnectedCard(t, handle)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := runAsync(func() error { return card.BeginContext(ctx) })
			waitFor(t, handle.started)
			if err := waitFor(t, runAsync(resource.Release)); err != nil {
				t.Fatal(err)
			}
			close(handle.finishBegin)
			requireEvents(t, events, "end")
			if blocked == "disconnect" {
				close(handle.finishEnd)
				requireEvents(t, events, "disconnect")
				if err := waitFor(t, result); !errors.Is(err, ErrCardRetired) {
					t.Fatalf("BeginContext during Disconnect = %v, want retired card", err)
				}
			} else {
				cancel()
				if err := waitFor(t, result); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrCardRetired) {
					t.Fatalf("BeginContext during End = %v, want cancellation and retired card", err)
				}
				requireNoEvents(t, events)
				close(handle.finishEnd)
				requireEvents(t, events, "disconnect")
			}
			requireNoEvents(t, events)
			close(handle.finishClose)
			requireEvents(t, events, "release")
			if err := card.End(); !errors.Is(err, ErrCardRetired) {
				t.Fatalf("caller End after cancellation = %v, want retired card", err)
			}
			requireNoEvents(t, events)
		})
	}
}

func TestEndFailureRetiresCard(t *testing.T) {
	events := make(chan string, 10)
	endErr := errors.New("native end failed")
	resource, card := newTestConnectedCard(t, &testCardHandle{events: events, endErr: endErr})
	if err := card.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := card.End(); !errors.Is(err, endErr) {
		t.Fatalf("End = %v, want %v", err, endErr)
	}
	if err := card.Begin(); !errors.Is(err, ErrCardRetired) {
		t.Fatalf("Begin after failed End = %v, want retired card", err)
	}
	if _, err := card.Transmit(nil); !errors.Is(err, ErrCardRetired) {
		t.Fatalf("Transmit after failed End = %v, want retired card", err)
	}
	requireEvents(t, events, "end")
	requireNoEvents(t, events)
	if err := errors.Join(card.Close(), resource.Release()); err != nil {
		t.Fatal(err)
	}
	requireEvents(t, events, "disconnect", "release")
	requireNoEvents(t, events)
}
