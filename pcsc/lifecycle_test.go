package pcsc

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/ebfe/scard"
)

func requireEvents(t *testing.T, events <-chan string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if got := waitFor(t, events); got != want {
			t.Fatalf("native operation = %s, want %s", got, want)
		}
	}
}

func requireNoEvents(t *testing.T, events <-chan string) {
	t.Helper()
	select {
	case event := <-events:
		t.Fatalf("unexpected native operation %s", event)
	default:
	}
}

func TestReleaseCompletesIdleCardCleanupBeforeReturning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := make(chan string, 10)
		finishClose, finishRelease := make(chan struct{}), make(chan struct{})
		firstErr := errors.New("first disconnect failed")
		secondErr := errors.New("second disconnect failed")
		releaseErr := errors.New("native release failed")
		handles := map[string]cardHandle{
			"first":  &testCardHandle{events: events, finishClose: finishClose, closeErr: firstErr},
			"second": &testCardHandle{events: events, finishClose: finishClose, closeErr: secondErr},
		}
		resource := newTestContext(&testContextHandle{
			events:        events,
			finishRelease: finishRelease,
			releaseErr:    releaseErr,
			connect:       func(reader string) (cardHandle, error) { return handles[reader], nil },
		})
		first := connectTestCard(t, resource, "first")
		second := connectTestCard(t, resource, "second")

		released := runAsync(resource.Release)
		requireEvents(t, events, "disconnect")
		synctest.Wait()
		if len(released) != 0 {
			t.Error("Release returned before native Disconnect completed")
		}
		close(finishClose)
		requireEvents(t, events, "disconnect", "release")
		synctest.Wait()
		if len(released) != 0 {
			t.Error("Release returned before native Release completed")
		}
		close(finishRelease)

		err := waitFor(t, released)
		for _, want := range []error{firstErr, secondErr, releaseErr} {
			if !errors.Is(err, want) {
				t.Errorf("Release error %v is missing %v", err, want)
			}
		}
		if again := resource.WaitReleased(t.Context()); again != err {
			t.Fatalf("WaitReleased = %v, want the original result %v", again, err)
		}
		if again := resource.Release(); again != err {
			t.Fatalf("repeated Release = %v, want the original result %v", again, err)
		}
		if err := first.Close(); !errors.Is(err, firstErr) {
			t.Errorf("first Close = %v, want %v", err, firstErr)
		}
		if err := second.Close(); !errors.Is(err, secondErr) {
			t.Errorf("second Close = %v, want %v", err, secondErr)
		}
		requireNoEvents(t, events)
	})
}

func TestReleaseDefersUntilTransactionOwnerEnds(t *testing.T) {
	events := make(chan string, 10)
	endErr := errors.New("native end failed")
	resource, card := newTestConnectedCard(t, &testCardHandle{events: events, endErr: endErr})
	if err := card.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := waitFor(t, runAsync(resource.Release)); err != nil {
		t.Fatal(err)
	}
	requireNoEvents(t, events)
	if err := card.End(); !errors.Is(err, endErr) {
		t.Fatalf("End = %v, want %v", err, endErr)
	}
	requireEvents(t, events, "end", "disconnect", "release")
	if err := card.End(); !errors.Is(err, ErrCardRetired) {
		t.Fatalf("repeated End = %v, want retired card", err)
	}
	requireNoEvents(t, events)
}

func TestCloseAndReleaseDeferCleanupDuringTransmit(t *testing.T) {
	for _, tc := range []struct {
		name          string
		inTransaction bool
		transmitErr   error
	}{
		{name: "outside transaction"},
		{name: "in transaction", inTransaction: true},
		{name: "native failure", transmitErr: scard.ErrCommError},
		{name: "native failure with retirement cause", transmitErr: ErrCardRetired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := make(chan string, 10)
			handle := &testCardHandle{
				finishEnd:      make(chan struct{}),
				finishTransmit: make(chan struct{}),
				finishClose:    make(chan struct{}),
				transmitErr:    tc.transmitErr,
				events:         events,
			}
			resource, card := newTestConnectedCard(t, handle)
			if tc.inTransaction {
				if err := card.Begin(); err != nil {
					t.Fatal(err)
				}
			}
			type transmitResult struct {
				response []byte
				err      error
			}
			transmitted := runAsync(func() transmitResult {
				response, err := card.Transmit(nil)
				return transmitResult{response: response, err: err}
			})
			requireEvents(t, events, "transmit")
			closed := runAsync(func() error { return errors.Join(card.Close(), resource.Release()) })
			if err := waitFor(t, closed); err != nil {
				t.Fatal(err)
			}
			requireNoEvents(t, events)
			if _, err := card.Transmit(nil); !errors.Is(err, ErrCardRetired) || !errors.Is(err, iso7816.ErrNotTransmitted) || err.Error() != ErrCardRetired.Error() {
				t.Fatalf("retired card accepted another Transmit: %v", err)
			}
			close(handle.finishTransmit)
			result := waitFor(t, transmitted)
			if !errors.Is(result.err, tc.transmitErr) || errors.Is(result.err, iso7816.ErrNotTransmitted) {
				t.Fatalf("in-flight Transmit after retirement = %v, want native error %v", result.err, tc.transmitErr)
			}
			if tc.transmitErr != nil {
				var nativeErr *Error
				if !errors.As(result.err, &nativeErr) || nativeErr.Op != "transmit" || nativeErr.Err != tc.transmitErr {
					t.Fatalf("native transmit error lost: %v", result.err)
				}
			}
			if tc.transmitErr == nil && !bytes.Equal(result.response, []byte{0x90, 0x00}) {
				t.Fatalf("in-flight Transmit response = %x, want 9000", result.response)
			}
			if tc.transmitErr != nil && result.response != nil {
				t.Fatalf("failed Transmit returned a response: %x", result.response)
			}
			if tc.inTransaction {
				requireNoEvents(t, events)
				ended := runAsync(card.End)
				requireEvents(t, events, "end")
				requireNoEvents(t, events)
				close(handle.finishEnd)
				if err := waitFor(t, ended); err != nil {
					t.Fatal(err)
				}
			}
			requireEvents(t, events, "disconnect")
			requireNoEvents(t, events)
			close(handle.finishClose)
			requireEvents(t, events, "release")
			if err := resource.WaitReleased(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(card.Close(), resource.Release()); err != nil {
				t.Fatal(err)
			}
			requireNoEvents(t, events)
		})
	}
}

func TestRetirementWakesQueuedOperationsButPreservesEnd(t *testing.T) {
	for _, name := range []string{"Close", "Release"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				events := make(chan string, 10)
				handle := &testCardHandle{events: events, finishTransmit: make(chan struct{})}
				resource, card := newTestConnectedCard(t, handle)
				if err := card.Begin(); err != nil {
					t.Fatal(err)
				}
				transmit := func() error { _, err := card.Transmit(nil); return err }
				activeTransmit := runAsync(transmit)
				requireEvents(t, events, "transmit")
				queuedBegin := runAsync(card.Begin)
				queuedTransmit := runAsync(transmit)
				queuedEnd := runAsync(card.End)
				synctest.Wait()
				if len(queuedBegin)+len(queuedTransmit)+len(queuedEnd) != 0 {
					t.Fatal("a queued operation returned while Transmit was blocked")
				}

				request := card.Close
				if name == "Release" {
					request = resource.Release
				}
				if err := request(); err != nil {
					t.Fatal(err)
				}
				for _, queued := range []<-chan error{queuedBegin, queuedTransmit} {
					if err := waitFor(t, queued); !errors.Is(err, ErrCardRetired) {
						t.Errorf("queued operation returned %v, want ErrCardRetired", err)
					}
				}
				if len(queuedEnd) != 0 {
					t.Fatal("End returned before the active Transmit")
				}
				requireNoEvents(t, events)

				close(handle.finishTransmit)
				if err := waitFor(t, activeTransmit); err != nil {
					t.Errorf("active Transmit returned %v", err)
				}
				if err := waitFor(t, queuedEnd); err != nil {
					t.Fatal(err)
				}
				if err := resource.Release(); err != nil {
					t.Fatal(err)
				}
				requireEvents(t, events, "end", "disconnect", "release")
				requireNoEvents(t, events)
			})
		})
	}
}

func TestWaitForDeferredCleanupReportsLateEndError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := make(chan string, 10)
		endErr := errors.New("late native end failed")
		closeErr := errors.New("native disconnect failed")
		releaseErr := errors.New("native release failed")
		handle := &testCardHandle{
			started: make(chan struct{}), finishBegin: make(chan struct{}), finishEnd: make(chan struct{}),
			finishClose: make(chan struct{}), endErr: endErr, closeErr: closeErr, events: events,
		}
		native := &testContextHandle{
			events: events, finishRelease: make(chan struct{}), releaseErr: releaseErr,
			connect: func(string) (cardHandle, error) { return handle, nil },
		}
		resource := newTestContext(native)
		card := connectTestCard(t, resource, "test reader")
		cardCopy, resourceCopy := *card, *resource
		closed := runAsync(func() error { return cardCopy.WaitClosed(t.Context()) })
		released := runAsync(func() error { return resourceCopy.WaitReleased(t.Context()) })

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		began := runAsync(func() error { return card.BeginContext(ctx) })
		waitFor(t, handle.started)
		cancel()
		if err := waitFor(t, began); !errors.Is(err, context.Canceled) {
			t.Fatalf("BeginContext = %v, want context cancellation", err)
		}
		if err := errors.Join(card.Close(), resource.Release()); err != nil {
			t.Fatal(err)
		}

		close(handle.finishBegin)
		requireEvents(t, events, "end")
		deadline, cancelWait := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancelWait()
		if err := card.WaitClosed(deadline); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WaitClosed during native End = %v, want deadline exceeded", err)
		}
		if err := resource.WaitReleased(deadline); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WaitReleased during native End = %v, want deadline exceeded", err)
		}
		requireNoEvents(t, events)
		close(handle.finishEnd)
		requireEvents(t, events, "disconnect")
		synctest.Wait()
		if len(closed)+len(released) != 0 {
			t.Fatal("cleanup wait returned before Disconnect completed")
		}

		close(handle.finishClose)
		requireEvents(t, events, "release")
		if err := waitFor(t, closed); !errors.Is(err, endErr) || !errors.Is(err, closeErr) {
			t.Fatalf("WaitClosed = %v, want late End and Disconnect errors", err)
		}
		if len(released) != 0 {
			t.Fatal("WaitReleased returned before native Release completed")
		}
		close(native.finishRelease)
		err := waitFor(t, released)
		for _, want := range []error{endErr, closeErr, releaseErr} {
			if !errors.Is(err, want) {
				t.Errorf("WaitReleased error %v is missing %v", err, want)
			}
		}
		if again := resource.WaitReleased(t.Context()); again != err {
			t.Fatalf("WaitReleased = %v, want stored result %v", again, err)
		}
		requireNoEvents(t, events)
	})
}

func TestCloseRetriesDisconnectWhileContextIsLive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := make(chan string, 10)
		closeErr := errors.New("native disconnect failed")
		handle := &testCardHandle{events: events, closeErr: closeErr}
		resource, card := newTestConnectedCard(t, handle)
		if err := card.Close(); !errors.Is(err, closeErr) {
			t.Fatalf("Close = %v, want %v", err, closeErr)
		}
		requireEvents(t, events, "disconnect")
		if err := card.WaitClosed(t.Context()); !errors.Is(err, closeErr) {
			t.Fatalf("WaitClosed = %v, want %v", err, closeErr)
		}

		handle.closeErr = nil
		handle.finishClose = make(chan struct{})
		retry := runAsync(card.Close)
		requireEvents(t, events, "disconnect")
		if err := card.Close(); err != nil {
			t.Fatalf("Close while retrying = %v", err)
		}
		if err := card.Begin(); !errors.Is(err, ErrCardRetired) {
			t.Fatalf("Begin while retrying = %v, want ErrCardRetired", err)
		}
		if err := resource.Release(); err != nil {
			t.Fatalf("Release while retrying = %v", err)
		}
		requireNoEvents(t, events)
		close(handle.finishClose)
		if err := waitFor(t, retry); err != nil {
			t.Fatalf("second Close = %v", err)
		}
		if err := errors.Join(card.WaitClosed(t.Context()), resource.WaitReleased(t.Context())); err != nil {
			t.Fatal(err)
		}
		requireEvents(t, events, "release")
		requireNoEvents(t, events)
	})
}

func TestReleaseCleansUpAfterFailedDisconnect(t *testing.T) {
	retryableErr := errors.New("native disconnect failed")
	for _, nativeErr := range []error{retryableErr, scard.ErrInvalidHandle} {
		t.Run(nativeErr.Error(), func(t *testing.T) {
			events := make(chan string, 10)
			resource, card := newTestConnectedCard(t, &testCardHandle{events: events, closeErr: nativeErr})
			if err := card.Close(); !errors.Is(err, nativeErr) {
				t.Fatalf("Close = %v, want %v", err, nativeErr)
			}
			requireEvents(t, events, "disconnect")
			err := resource.Release()
			if nativeErr == scard.ErrInvalidHandle {
				if err != nil {
					t.Fatalf("Release after invalid handle = %v", err)
				}
			} else {
				if !errors.Is(err, nativeErr) {
					t.Fatalf("Release = %v, want %v", err, nativeErr)
				}
				requireEvents(t, events, "disconnect")
			}
			requireEvents(t, events, "release")
			if err := card.Close(); !errors.Is(err, nativeErr) {
				t.Fatalf("Close after Release = %v, want %v", err, nativeErr)
			}
			requireNoEvents(t, events)
		})
	}
}

func TestReleasePreservesNativeFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		events := make(chan string, 10)
		native := &testContextHandle{
			events:        events,
			finishRelease: make(chan struct{}),
			releaseErr:    scard.ErrCommError,
		}
		resource := newTestContext(native)
		copied := *resource
		released := runAsync(resource.Release)
		requireEvents(t, events, "release")
		if err := copied.Release(); err != nil {
			t.Fatalf("Release while native Release is running = %v", err)
		}
		waited := runAsync(func() error { return copied.WaitReleased(t.Context()) })
		synctest.Wait()
		if len(waited) != 0 {
			t.Fatal("WaitReleased returned before native Release completed")
		}
		requireNoEvents(t, events)
		close(native.finishRelease)

		first := waitFor(t, released)
		if !errors.Is(first, scard.ErrCommError) {
			t.Fatalf("Release = %v, want communication error", first)
		}
		if err := waitFor(t, waited); err != first {
			t.Fatalf("WaitReleased = %v, want original result %v", err, first)
		}

		// PC/SC Lite drops the local context even after a communication error.
		native.releaseErr = scard.ErrInvalidHandle
		if err := copied.Release(); err != first {
			t.Errorf("repeated Release = %v, want original result %v", err, first)
		}
		if err := resource.WaitReleased(t.Context()); err != first {
			t.Errorf("WaitReleased after repeated Release = %v, want original result %v", err, first)
		}
		requireNoEvents(t, events)
	})
}

func TestCardCopiesShareNativeOwnership(t *testing.T) {
	events := make(chan string, 10)
	handle := &testCardHandle{events: events, finishTransmit: make(chan struct{})}
	resource, card := newTestConnectedCard(t, handle)
	copied := *card

	transmitted := runAsync(func() error { _, err := card.Transmit(nil); return err })
	requireEvents(t, events, "transmit")
	if err := copied.Close(); err != nil {
		t.Fatal(err)
	}
	requireNoEvents(t, events)
	if err := resource.Release(); err != nil {
		t.Fatal(err)
	}
	requireNoEvents(t, events)
	close(handle.finishTransmit)
	if err := waitFor(t, transmitted); err != nil {
		t.Fatalf("in-flight Transmit after closing the copy: %v", err)
	}
	requireEvents(t, events, "disconnect", "release")
	if err := errors.Join(card.Close(), copied.Close(), resource.Release()); err != nil {
		t.Fatal(err)
	}
	requireNoEvents(t, events)
}

func TestReleaseDefersNativeContextWhileListingReaders(t *testing.T) {
	events := make(chan string, 10)
	finish := make(chan struct{})
	nativeErr := errors.New("reader listing failed")
	resource := newTestContext(&testContextHandle{events: events, list: func() ([]string, error) {
		events <- "list"
		<-finish
		return nil, nativeErr
	}})
	copied := *resource
	listed := runAsync(func() error { _, err := resource.ListReaders(); return err })
	requireEvents(t, events, "list")
	if err := waitFor(t, runAsync(copied.Release)); err != nil {
		t.Fatal(err)
	}
	requireNoEvents(t, events)
	if _, err := resource.ListReaders(); !errors.Is(err, ErrContextReleased) {
		t.Fatalf("retired context accepted another list: %v", err)
	}
	close(finish)
	if err := waitFor(t, listed); !errors.Is(err, ErrContextReleased) || !errors.Is(err, nativeErr) {
		t.Fatalf("in-flight ListReaders after retirement: %v", err)
	}
	requireEvents(t, events, "release")
	if err := resource.Release(); err != nil {
		t.Fatal(err)
	}
	requireNoEvents(t, events)
}

func TestReleaseDisposesLateConnectedHandleBeforeReleasingContext(t *testing.T) {
	events := make(chan string, 10)
	finish := make(chan struct{})
	closeErr := errors.New("late disconnect failed")
	handle := &testCardHandle{events: events, finishClose: make(chan struct{}), closeErr: closeErr}
	resource := newTestContext(&testContextHandle{events: events, connect: func(string) (cardHandle, error) {
		events <- "connect"
		<-finish
		return handle, nil
	}})
	type connectResult struct {
		card *Card
		err  error
	}
	connected := runAsync(func() connectResult {
		card, err := resource.Connect("test reader")
		return connectResult{card, err}
	})
	requireEvents(t, events, "connect")
	if err := waitFor(t, runAsync(resource.Release)); err != nil {
		t.Fatal(err)
	}
	requireNoEvents(t, events)
	close(finish)
	requireEvents(t, events, "disconnect")
	requireNoEvents(t, events)
	close(handle.finishClose)
	result := waitFor(t, connected)
	if result.card != nil || !errors.Is(result.err, ErrContextReleased) || !errors.Is(result.err, closeErr) {
		t.Fatalf("late Connect returned card %p, error %v", result.card, result.err)
	}
	requireEvents(t, events, "release")
	if err := resource.Release(); !errors.Is(err, closeErr) {
		t.Fatalf("repeated Release = %v, want %v", err, closeErr)
	}
	requireNoEvents(t, events)
}

func TestReleaseWaitsForEveryConnectedCard(t *testing.T) {
	firstEvents, secondEvents, contextEvents := make(chan string, 10), make(chan string, 10), make(chan string, 10)
	first := &testCardHandle{events: firstEvents, finishTransmit: make(chan struct{})}
	second := &testCardHandle{events: secondEvents, finishClose: make(chan struct{})}
	resource := newTestContext(&testContextHandle{events: contextEvents, connect: func(reader string) (cardHandle, error) {
		if reader == "first" {
			return first, nil
		}
		return second, nil
	}})
	firstCard := connectTestCard(t, resource, "first")
	connectTestCard(t, resource, "second")
	transmitted := runAsync(func() error { _, err := firstCard.Transmit(nil); return err })
	requireEvents(t, firstEvents, "transmit")
	if err := waitFor(t, runAsync(resource.Release)); err != nil {
		t.Fatal(err)
	}
	requireEvents(t, secondEvents, "disconnect")
	requireNoEvents(t, firstEvents)
	requireNoEvents(t, contextEvents)
	close(first.finishTransmit)
	if err := waitFor(t, transmitted); err != nil {
		t.Fatalf("first Transmit after retirement: %v", err)
	}
	requireEvents(t, firstEvents, "disconnect")
	requireNoEvents(t, contextEvents)
	close(second.finishClose)
	requireEvents(t, contextEvents, "release")
}

func TestTransactionReleasesNativeHandleWhenCallbackPanics(t *testing.T) {
	events := make(chan string, 10)
	resource, card := newTestConnectedCard(t, &testCardHandle{events: events})
	func() {
		defer func() {
			if got := recover(); got != "callback panic" {
				t.Fatalf("recovered %v, want callback panic", got)
			}
		}()
		_ = Transaction(card, func() error { panic("callback panic") })
	}()
	if err := errors.Join(card.Close(), resource.Release()); err != nil {
		t.Fatal(err)
	}
	requireEvents(t, events, "end", "disconnect", "release")
	requireNoEvents(t, events)
}

func TestTransactionReleasesNativeHandleWhenAPDULoggerPanics(t *testing.T) {
	for _, tc := range []struct {
		name      string
		direction string
	}{{"request", "->"}, {"response", "<-"}} {
		t.Run(tc.name, func(t *testing.T) {
			events := make(chan string, 10)
			resource, card := newTestConnectedCard(t, &testCardHandle{events: events})
			loggerErr := errors.New("APDU logger panic")
			configureTestLogger(t, func(direction string, _ []byte) {
				if direction == tc.direction {
					panic(loggerErr)
				}
			})

			panicked := make(chan any, 1)
			go func() {
				defer func() { panicked <- recover() }()
				_ = Transaction(card, func() error {
					_, err := card.Transmit(nil)
					return err
				})
			}()
			if got := waitFor(t, panicked); got != loggerErr {
				t.Fatalf("recovered %v, want original logger panic", got)
			}
			closed := runAsync(func() error { return errors.Join(card.Close(), resource.Release()) })
			if err := waitFor(t, closed); err != nil {
				t.Fatal(err)
			}
			if tc.direction == "<-" {
				requireEvents(t, events, "transmit")
			}
			requireEvents(t, events, "end", "disconnect", "release")
			requireNoEvents(t, events)
		})
	}
}

func TestAPDULoggerCanEndTransaction(t *testing.T) {
	events := make(chan string, 10)
	resource, card := newTestConnectedCard(t, &testCardHandle{events: events})
	if err := card.Begin(); err != nil {
		t.Fatal(err)
	}
	var endErr error
	configureTestLogger(t, func(direction string, _ []byte) {
		if direction == "<-" {
			endErr = card.End()
		}
	})

	transmitted := runAsync(func() error { _, err := card.Transmit(nil); return err })
	if err := waitFor(t, transmitted); err != nil {
		t.Fatal(err)
	}
	if endErr != nil {
		t.Fatalf("End in the response logger: %v", endErr)
	}
	if err := resource.Release(); err != nil {
		t.Fatal(err)
	}
	requireEvents(t, events, "transmit", "end", "disconnect", "release")
	requireNoEvents(t, events)
}

func TestAPDULoggerCanCloseBeforeTransmit(t *testing.T) {
	events := make(chan string, 10)
	resource, card := newTestConnectedCard(t, &testCardHandle{events: events})
	var closeErr error
	configureTestLogger(t, func(direction string, _ []byte) {
		if direction == "->" {
			closeErr = card.Close()
		}
	})

	if _, err := card.Transmit(nil); !errors.Is(err, ErrCardRetired) || !errors.Is(err, iso7816.ErrNotTransmitted) {
		t.Fatalf("Transmit after Close in the request logger = %v, want retired card", err)
	}
	if _, err := card.Transmit(nil); !errors.Is(err, ErrCardRetired) || !errors.Is(err, iso7816.ErrNotTransmitted) {
		t.Fatalf("Transmit on a retired card with a logger = %v, want a pre-transmit rejection", err)
	}
	if closeErr != nil {
		t.Fatalf("Close in the request logger: %v", closeErr)
	}
	if err := resource.Release(); err != nil {
		t.Fatal(err)
	}
	requireEvents(t, events, "disconnect", "release")
	requireNoEvents(t, events)
}

func TestTransmitWithoutAPDULogging(t *testing.T) {
	events := make(chan string, 10)
	resource, card := newTestConnectedCard(t, &testCardHandle{events: events})
	var logged []string
	configureTestLogger(t, func(direction string, _ []byte) { logged = append(logged, direction) })

	if _, handled, err := card.TransmitWithoutAPDULogging(struct{ *Card }{card}, nil); handled || err != nil {
		t.Fatalf("embedded receiver handled = %v, error = %v", handled, err)
	}
	if response, handled, err := card.TransmitWithoutAPDULogging(card, nil); !handled || err != nil || len(response) != 2 {
		t.Fatalf("unlogged Transmit response = %x, handled = %v, error = %v", response, handled, err)
	}
	if len(logged) != 0 {
		t.Errorf("unlogged Transmit invoked logger %d times", len(logged))
	}
	if _, err := card.Transmit(nil); err != nil {
		t.Fatal(err)
	}
	if len(logged) != 2 || logged[0] != "->" || logged[1] != "<-" {
		t.Fatalf("ordinary Transmit logger calls = %v", logged)
	}
	if err := resource.Release(); err != nil {
		t.Fatal(err)
	}
	requireEvents(t, events, "transmit", "transmit", "disconnect", "release")
	requireNoEvents(t, events)
}

func configureTestLogger(t *testing.T, logger func(direction string, payload []byte)) {
	t.Helper()
	previous := apduLogger.Load()
	SetAPDULogger(logger)
	t.Cleanup(func() { apduLogger.Store(previous) })
}
