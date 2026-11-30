package pcsc

import (
	"errors"
	"testing"
	"testing/synctest"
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
	if err := card.End(); !errors.Is(err, errCardRetired) {
		t.Fatalf("repeated End = %v, want retired card", err)
	}
	requireNoEvents(t, events)
}

func TestCloseAndReleaseDeferCleanupDuringTransmit(t *testing.T) {
	for _, tc := range []struct {
		name          string
		inTransaction bool
	}{{"outside transaction", false}, {"in transaction", true}} {
		t.Run(tc.name, func(t *testing.T) {
			events := make(chan string, 10)
			handle := &testCardHandle{
				finishEnd:      make(chan struct{}),
				finishTransmit: make(chan struct{}),
				events:         events,
			}
			resource, card := newTestConnectedCard(t, handle)
			if tc.inTransaction {
				if err := card.Begin(); err != nil {
					t.Fatal(err)
				}
			}
			transmitted := runAsync(func() error {
				response, err := card.Transmit(nil)
				if response != nil {
					return errors.New("retired Transmit returned a response")
				}
				return err
			})
			requireEvents(t, events, "transmit")
			closed := runAsync(func() error { return errors.Join(card.Close(), resource.Release()) })
			if err := waitFor(t, closed); err != nil {
				t.Fatal(err)
			}
			requireNoEvents(t, events)
			if _, err := card.Transmit(nil); !errors.Is(err, errCardRetired) {
				t.Fatalf("retired card accepted another Transmit: %v", err)
			}
			close(handle.finishTransmit)
			if err := waitFor(t, transmitted); !errors.Is(err, errCardRetired) {
				t.Fatalf("in-flight Transmit after retirement: %v", err)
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
			requireEvents(t, events, "disconnect", "release")
			if err := errors.Join(card.Close(), resource.Release()); err != nil {
				t.Fatal(err)
			}
			requireNoEvents(t, events)
		})
	}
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
	if err := waitFor(t, transmitted); !errors.Is(err, errCardRetired) {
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
	if _, err := resource.ListReaders(); !errors.Is(err, errContextReleased) {
		t.Fatalf("retired context accepted another list: %v", err)
	}
	close(finish)
	if err := waitFor(t, listed); !errors.Is(err, errContextReleased) || !errors.Is(err, nativeErr) {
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
	if result.card != nil || !errors.Is(result.err, errContextReleased) || !errors.Is(result.err, closeErr) {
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
	if err := waitFor(t, transmitted); !errors.Is(err, errCardRetired) {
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

	if _, err := card.Transmit(nil); !errors.Is(err, errCardRetired) {
		t.Fatalf("Transmit after Close in the request logger = %v, want retired card", err)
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

func configureTestLogger(t *testing.T, logger func(direction string, payload []byte)) {
	t.Helper()
	previous := apduLogger.Load()
	SetAPDULogger(logger)
	t.Cleanup(func() { apduLogger.Store(previous) })
}
