package piv

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

type coordinatedTestCard struct {
	transactionCard
	transmit func([]byte) ([]byte, error)
	close    func() error
}

func (c *coordinatedTestCard) DirectAPDUResponses(transport any) bool { return c == transport }

func (c *coordinatedTestCard) Transmit(command []byte) ([]byte, error) {
	if c.transmit != nil {
		return c.transmit(command)
	}
	return c.transactionCard.Transmit(command)
}

func (c *coordinatedTestCard) Close() error { return c.close() }

func TestSharedCoordinatorSerializesTransactionsLivenessAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		var coordinator ConnectionCoordinator
		card := new(coordinatedTestCard)
		first := NewClientWithCoordinator(WithAPDULogger(card, NewWriterAPDULogger(nil, nil)), &coordinator)
		second := NewClientWithCoordinator(card, &coordinator)
		active, resume := make(chan *Client), make(chan struct{})
		checking, finishCheck := make(chan struct{}), make(chan struct{})
		closed := make(chan struct{})
		card.end = func() error {
			if card.ended.Load() == 2 {
				close(checking)
				<-finishCheck
			}
			return nil
		}
		card.close = func() error { close(closed); return nil }

		firstResult := make(chan error, 1)
		go func() {
			firstResult <- first.WithTransaction(ctx, func(scoped *Client) error {
				if _, err := scoped.ExecuteChecked(&iso7816.Command{Cla: 0x10, Ins: 0xDB, Data: []byte{1}, Le: -1}); err != nil {
					return err
				}
				active <- scoped
				<-resume
				return scoped.WithTransaction(ctx, func(nested *Client) error {
					_, err := nested.ExecuteChecked(&iso7816.Command{Ins: 0xDB, Data: []byte{2}, Le: -1})
					return err
				})
			})
		}()
		scoped := <-active
		independent := NewClientWithCoordinator(new(transactionCard), new(ConnectionCoordinator))
		if err := independent.WithTransaction(ctx, (*Client).Select); err != nil {
			t.Fatalf("independent connection could not run concurrently: %v", err)
		}

		probe := func(*Client) error { return nil }
		waitCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		canceledCheck := make(chan error, 1)
		go func() { canceledCheck <- second.WithTransaction(waitCtx, probe) }()
		synctest.Wait()
		cancel()
		if err := <-canceledCheck; !errors.Is(err, context.Canceled) || card.begun.Load() != 1 {
			t.Fatalf("canceled probe: begins=%d, err=%v", card.begun.Load(), err)
		}

		checkResult := make(chan error, 1)
		go func() { checkResult <- second.WithTransaction(ctx, probe) }()
		synctest.Wait()
		if card.begun.Load() != 1 {
			t.Fatal("liveness check interleaved with the first client's transaction")
		}
		close(resume)
		if err := <-firstResult; err != nil {
			t.Fatal(err)
		}
		if err := scoped.Select(); !errors.Is(err, errTransactionEnded) {
			t.Fatalf("expired scope accepted a command: %v", err)
		}
		<-checking
		closeResult := make(chan error, 1)
		go func() { closeResult <- coordinator.WithExclusive(ctx, card.Close) }()
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("Close ran before the liveness check finished")
		default:
		}
		close(finishCheck)
		if err := <-checkResult; err != nil {
			t.Fatal(err)
		}
		if err := <-closeResult; err != nil {
			t.Fatal(err)
		}
		if card.begun.Load() != 2 || card.ended.Load() != 2 || card.commands.Load() != 2 {
			t.Fatalf("begins/ends/commands = %d/%d/%d, want 2/2/2", card.begun.Load(), card.ended.Load(), card.commands.Load())
		}
	})
}

func TestSharedCoordinatorKeepsResponseContinuationTogether(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var coordinator ConnectionCoordinator
		card := new(coordinatedTestCard)
		following, resume := make(chan struct{}), make(chan struct{})
		instructions := make(chan byte, 3)
		card.transmit = func(command []byte) ([]byte, error) {
			ins := command[1]
			instructions <- ins
			switch ins {
			case 0xCB:
				return []byte{1, 0x61, 0x01}, nil
			case 0xC0:
				close(following)
				<-resume
				return []byte{2, 0x90, 0x00}, nil
			default:
				return []byte{0x90, 0x00}, nil
			}
		}
		first := NewClientWithCoordinator(card, &coordinator)
		second := NewClientWithCoordinator(card, &coordinator)
		firstResult := make(chan error, 1)
		go func() {
			response, err := first.ExecuteChecked(&iso7816.Command{Ins: 0xCB})
			if err == nil && !bytes.Equal(response.Data, []byte{1, 2}) {
				t.Errorf("response data = %x, want 0102", response.Data)
			}
			firstResult <- err
		}()
		<-following
		secondResult := make(chan error, 1)
		go func() { secondResult <- second.Select() }()
		synctest.Wait()
		if len(instructions) != 2 {
			t.Fatal("another client sent a command during the response continuation")
		}
		close(resume)
		if err := <-firstResult; err != nil {
			t.Fatal(err)
		}
		if err := <-secondResult; err != nil {
			t.Fatal(err)
		}
		for _, want := range []byte{0xCB, 0xC0, 0xA4} {
			if got := <-instructions; got != want {
				t.Fatalf("instruction = %02x, want %02x", got, want)
			}
		}
	})
}

func TestTransactionCancellationKeepsInFlightResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		started, finish := make(chan struct{}), make(chan struct{})
		card := &coordinatedTestCard{transmit: func([]byte) ([]byte, error) {
			close(started)
			<-finish
			return []byte{0x90, 0x00}, nil
		}}
		result := make(chan error, 1)
		go func() { result <- NewClient(card).WithTransaction(ctx, (*Client).Select) }()
		<-started
		cancel()
		close(finish)
		if err := <-result; err != nil || card.ended.Load() != 1 {
			t.Fatalf("in-flight APDU response was lost: ends=%d, err=%v", card.ended.Load(), err)
		}
	})
}
