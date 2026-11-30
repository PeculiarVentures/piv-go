package pcsc

// Transaction executes fn within a card transaction.
// It calls Begin before fn and End after fn returns or panics.
// An error from fn takes precedence over an error from End.
func Transaction(card *Card, fn func() error) (resultErr error) {
	if err := card.Begin(); err != nil {
		return err
	}
	defer func() {
		if endErr := card.End(); resultErr == nil {
			resultErr = endErr
		}
	}()
	return fn()
}
