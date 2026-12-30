//go:build !windows && (!cgo || (!darwin && !linux))

package main

import q "github.com/PeculiarVentures/piv-go/internal/qualification"

// The CLI target resolver links PC/SC. On simulator-only builds use the
// same ordered selectors and public result fields without linking a driver.
func (r *runner) listObjects() (q.ObjectListResult, any, error) {
	inventory, err := q.ListObjects(r.client)
	return inventory, map[string]any{"command": "diag-object-list", "result": inventory, "target": map[string]string{"reader": "YubiKey 5C NFC", "adapter": "yubikey", "selection": "qualification"}}, err
}
