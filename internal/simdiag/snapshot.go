// Package simdiag shares redacted simulator snapshot errors with the CLI.
package simdiag

import (
	"errors"

	"github.com/PeculiarVentures/piv-go/emulator/store"
)

type snapshotError struct {
	message string
	kind    error
	legacy  bool
}

func (e snapshotError) Error() string { return e.message }
func (e snapshotError) Unwrap() error { return e.kind }

// NewSnapshotError records a fixed diagnostic from the simulator decoder.
func NewSnapshotError(message string, kind error, legacy bool) error {
	return snapshotError{message: message, kind: kind, legacy: legacy}
}

// Describe returns a safe message and recovery hint for snapshot errors.
// It returns empty strings for other failures.
func Describe(err error) (message, hint string) {
	const recreate = "recreate the virtual card with piv sim create and a new card ID"
	var issue snapshotError
	if errors.As(err, &issue) {
		message = issue.message
	}
	switch {
	case errors.Is(err, store.ErrCorrupt):
		if message == "" {
			message = "virtual card snapshot is corrupt or invalid"
		}
		return message, recreate
	case errors.Is(err, store.ErrUnsupportedVersion):
		if message == "" {
			message = "virtual card snapshot has an unsupported version"
		}
		if issue.legacy {
			return message, recreate
		}
		return message, "try a compatible or newer piv build, or " + recreate
	}
	return "", ""
}
