package adapters

import (
	"context"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type sessionTransactionCard struct {
	*emulator.Card
	begins, ends int
}

func (c *sessionTransactionCard) Begin() error { c.begins++; return c.Card.Begin() }
func (c *sessionTransactionCard) End() error   { c.ends++; return c.Card.End() }

func TestSessionTransactionSelectsOnceAndIsolatesScope(t *testing.T) {
	card := &sessionTransactionCard{Card: emulator.NewCard()}
	card.SetSuccessResponse(0xA4, nil)
	session := NewSession(piv.NewClient(card), WithManagementCredentials(piv.Alg3DES, []byte{1, 2, 3}))
	if err := session.WithTransaction(func(scoped *Session) error {
		if scoped == session || scoped.Client == session.Client || !scoped.Client.InTransaction() || session.Client.InTransaction() {
			t.Fatal("transaction escaped callback scope")
		}
		scoped.ManagementKey[0] = 9
		return scoped.WithTransaction(func(nested *Session) error {
			if !nested.Client.InTransaction() {
				t.Fatal("lost nested transaction")
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if card.begins != 1 || card.ends != 1 || card.InTransaction || len(card.TransmittedCommands) != 1 || session.ManagementKey[0] != 1 {
		t.Fatalf("invalid transaction lifecycle: %+v", card)
	}
}

func TestSessionTransactionReleasesAfterSelectFailure(t *testing.T) {
	card := &sessionTransactionCard{Card: emulator.NewCard()}
	card.SetResponse(0xA4, nil, iso7816.SwInsNotSupported)
	session := NewSession(piv.NewClient(card))
	called := false
	err := session.WithTransaction(func(*Session) error { called = true; return nil })
	if !iso7816.IsStatus(err, iso7816.SwInsNotSupported) || called || card.begins != 1 || card.ends != 1 || card.InTransaction {
		t.Fatalf("SELECT failure cleanup: %v", err)
	}
}

func TestSessionTransactionHonorsCanceledContext(t *testing.T) {
	card := &sessionTransactionCard{Card: emulator.NewCard()}
	session := NewSession(piv.NewClient(card))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := session.WithTransactionContext(ctx, func(*Session) error { t.Fatal("canceled callback ran"); return nil })
	if !errors.Is(err, context.Canceled) || card.begins != 0 || len(card.TransmittedCommands) != 0 {
		t.Fatalf("canceled acquisition: %v", err)
	}
}
