package piv

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type transactionCard struct {
	begin    func() error
	end      func() error
	begun    atomic.Int32
	ended    atomic.Int32
	commands atomic.Int32
}

func (c *transactionCard) Begin() error {
	c.begun.Add(1)
	if c.begin != nil {
		return c.begin()
	}
	return nil
}

func (c *transactionCard) End() error {
	c.ended.Add(1)
	if c.end != nil {
		return c.end()
	}
	return nil
}

func (c *transactionCard) Close() error                           { return nil }
func (c *transactionCard) DirectAPDUResponses(transport any) bool { return c == transport }
func (c *transactionCard) Transmit([]byte) ([]byte, error) {
	c.commands.Add(1)
	return []byte{0x90, 0x00}, nil
}

type contextTransactionCard struct {
	transactionCard
	beginContext func(context.Context) error
}

func (c *contextTransactionCard) BeginContext(ctx context.Context) error {
	return c.beginContext(ctx)
}

func waitTransactionTest[T any](t *testing.T, result <-chan T) T {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for transaction")
		var zero T
		return zero
	}
}

func TestClientWithTransactionScopeAndNestedCallback(t *testing.T) {
	card := new(transactionCard)
	client := NewClient(card)
	var scope *Client
	ctx := context.Background()
	err := client.WithTransaction(ctx, func(scoped *Client) error {
		scope = scoped
		if scope == client || !scope.InTransaction() || client.InTransaction() {
			t.Fatal("active marker must belong to the scoped client")
		}
		return scope.WithTransaction(ctx, func(nested *Client) error {
			if nested != scope || card.begun.Load() != 1 || card.ended.Load() != 0 || card.commands.Load() != 0 {
				t.Fatal("nested transaction opened a new transport transaction or selected an applet")
			}
			return nested.Select()
		})
	})
	if err != nil || scope.InTransaction() || card.begun.Load() != 1 || card.ended.Load() != 1 || card.commands.Load() != 1 {
		t.Fatalf("scope lifetime = %t, begin/end/commands = %d/%d/%d, error = %v", scope.InTransaction(), card.begun.Load(), card.ended.Load(), card.commands.Load(), err)
	}
	if err := scope.Select(); !errors.Is(err, errTransactionEnded) {
		t.Fatalf("expired scope accepted an APDU: %v", err)
	}
	if err := scope.WithTransaction(ctx, func(*Client) error { return nil }); !errors.Is(err, errTransactionEnded) {
		t.Fatalf("expired scope accepted a nested transaction: %v", err)
	}
}

func TestClientWithTransactionUnlocksAfterErrorAndPanic(t *testing.T) {
	operationErr, cleanupErr := errors.New("callback failed"), errors.New("end failed")
	card := &transactionCard{end: func() error { return cleanupErr }}
	client := NewClient(card)
	ctx := context.Background()
	if err := client.WithTransaction(ctx, func(*Client) error { return operationErr }); !errors.Is(err, operationErr) || !errors.Is(err, cleanupErr) {
		t.Fatalf("callback or cleanup error lost: %v", err)
	}
	func() {
		defer func() {
			if got := recover(); got != "callback panic" {
				t.Fatalf("panic = %v", got)
			}
		}()
		_ = client.WithTransaction(ctx, func(*Client) error { panic("callback panic") })
	}()
	card.end = nil
	if err := client.WithTransaction(ctx, func(*Client) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if card.begun.Load() != 3 || card.ended.Load() != 3 {
		t.Fatalf("begin/end = %d/%d, want one pair per attempted transaction", card.begun.Load(), card.ended.Load())
	}
}

func TestClientWithTransactionEndErrorPreservesCallbackOutcome(t *testing.T) {
	callbackErr, endErr := errors.New("callback failed"), errors.New("end failed")
	for _, tc := range []struct {
		name   string
		change bool
		err    error
	}{
		{"successful change", true, nil},
		{"successful read", false, nil},
		{"failed callback", false, callbackErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &transactionCard{end: func() error { return endErr }}
			client := NewClient(card)
			var changed bool
			err := client.WithTransaction(context.Background(), func(scoped *Client) error {
				if tc.change {
					if err := scoped.PutData(0x5FC105, []byte{0x53, 0}); err != nil {
						return err
					}
					changed = true
				} else if _, err := scoped.GetData(0x5FC105); err != nil {
					return err
				}
				return tc.err
			})
			var end *TransactionEndError
			if !errors.As(err, &end) || end.CallbackSucceeded != (tc.err == nil) || end.CallbackError != tc.err || end.Err != endErr {
				t.Fatalf("end error outcome = %#v, error = %v", end, err)
			}
			if !errors.Is(err, endErr) || tc.err != nil && !errors.Is(err, tc.err) || changed != tc.change {
				t.Fatalf("changed = %t, error = %v", changed, err)
			}
		})
	}
	card := &transactionCard{begin: func() error { return endErr }}
	err := NewClient(card).WithTransaction(context.Background(), func(*Client) error { return nil })
	var end *TransactionEndError
	if !errors.Is(err, endErr) || errors.As(err, &end) || card.ended.Load() != 0 {
		t.Fatalf("acquisition failure misclassified as finalization: %v", err)
	}
}

func TestClientWithTransactionSerializesRootAcquisitions(t *testing.T) {
	card := new(transactionCard)
	client := NewClient(card)
	active, resume := make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() {
		first <- client.WithTransaction(context.Background(), func(*Client) error {
			close(active)
			<-resume
			return nil
		})
	}()
	waitTransactionTest(t, active)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	var called bool
	err := client.WithTransaction(ctx, func(*Client) error { called = true; return nil })
	if !errors.Is(err, context.DeadlineExceeded) || called || card.begun.Load() != 1 {
		t.Fatalf("queued transaction = %v, callback called = %t, begins = %d", err, called, card.begun.Load())
	}
	close(resume)
	if err := waitTransactionTest(t, first); err != nil {
		t.Fatal(err)
	}
	if err := client.WithTransaction(context.Background(), func(*Client) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if card.begun.Load() != 2 || card.ended.Load() != 2 {
		t.Fatalf("begin/end = %d/%d", card.begun.Load(), card.ended.Load())
	}
}

func TestClientWithTransactionForwardsCancelableAcquisition(t *testing.T) {
	started := make(chan struct{})
	card := &contextTransactionCard{beginContext: func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}}
	client := NewClient(WithAPDULogger(card, NewWriterAPDULogger(nil, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- client.WithTransaction(ctx, func(*Client) error { return errors.New("unexpected callback") })
	}()
	waitTransactionTest(t, started)
	cancel()
	if err := waitTransactionTest(t, result); !errors.Is(err, context.Canceled) || card.begun.Load() != 0 || card.ended.Load() != 0 {
		t.Fatalf("cancelable acquisition = %v, fallback begin/end = %d/%d", err, card.begun.Load(), card.ended.Load())
	}
}

func TestClientWithTransactionReleasesFallbackAcquisitionAfterCancel(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	card := &transactionCard{begin: func() error { close(started); <-finish; return nil }}
	client := NewClient(card)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- client.WithTransaction(ctx, func(*Client) error { return errors.New("unexpected callback") })
	}()
	waitTransactionTest(t, started)
	cancel()
	select {
	case err := <-result:
		t.Fatalf("custom transport returned from acquisition before Begin completed: %v", err)
	default:
	}
	close(finish)
	if err := waitTransactionTest(t, result); !errors.Is(err, context.Canceled) || card.ended.Load() != 1 {
		t.Fatalf("late acquisition = %v, end count = %d", err, card.ended.Load())
	}
}
