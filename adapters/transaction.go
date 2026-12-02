package adapters

import (
	"context"
	"fmt"

	"github.com/PeculiarVentures/piv-go/piv"
)

// WithTransaction runs a managed operation under a card transaction. Direct
// callers requiring bounded lock acquisition should use WithTransactionContext.
func (s *Session) WithTransaction(fn func(*Session) error) error {
	return s.WithTransactionContext(context.Background(), fn)
}

// WithTransactionContext selects PIV (or preserves an established protected
// selection) after acquiring a new transaction and supplies an isolated session
// using the scoped client. Nested calls reuse the scope. Resolve input first.
func (s *Session) WithTransactionContext(ctx context.Context, fn func(*Session) error) error {
	if err := requireSessionClient(s); err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("adapters: transaction callback is required")
	}
	nested := s.Client.InTransaction()
	return s.Client.WithTransaction(ctx, func(client *piv.Client) error {
		transaction := s.Clone()
		transaction.Client = client
		if !nested {
			if err := client.SelectForTransaction(); err != nil {
				return err
			}
		}
		return fn(transaction)
	})
}
