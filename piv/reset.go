package piv

import (
	"fmt"

	"github.com/PeculiarVentures/piv-go/internal/operation"
)

// Reset resets the selected PIV application to its initial state.
// Cards typically require both PIN and PUK to be blocked before accepting it.
func (c *Client) Reset() (err error) {
	c, tracker := c.startOperation(OperationReset)
	defer func() { err = finishOperation(tracker, err) }()

	tracker.SetStage("write")
	c = c.defaultOperationStep(operation.Step{Stage: "write", Role: operation.Target})
	resp, err := c.sendCommand(resetCommand())
	if err != nil {
		return fmt.Errorf("piv: reset token: %w", err)
	}
	if err := resp.Err(); err != nil {
		return fmt.Errorf("piv: reset token: %w", err)
	}
	tracker.Confirm()
	return nil
}
