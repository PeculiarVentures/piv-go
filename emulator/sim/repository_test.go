package sim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/simdiag"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func TestRepositoryErrorClassificationDoesNotExposeDiagnostics(t *testing.T) {
	const privatePath = "private-snapshot-path"
	pathError := &fs.PathError{Op: "open", Path: privatePath, Err: fs.ErrPermission}
	for _, tc := range []struct {
		name, operation string
		cause, expected error
		wantIO          bool
	}{
		{"open", "open card", pathError, fs.ErrPermission, true},
		{"commit", "commit snapshot", errors.Join(io.ErrShortWrite, iso7816.ErrNotTransmitted), io.ErrShortWrite, true},
		{"busy", "open card", errors.Join(store.ErrBusy, pathError), store.ErrBusy, false},
		{"unknown commit", "commit snapshot", errors.Join(store.ErrCommitUnknown, pathError), store.ErrCommitUnknown, false},
		{"canceled", "create card", errors.Join(context.Canceled, pathError), context.Canceled, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := repositoryError(tc.operation, tc.cause)
			if !errors.Is(err, tc.expected) || errors.Is(err, ErrRepositoryIO) != tc.wantIO {
				t.Fatalf("incorrect repository error classification: %v", err)
			}
			if errors.Is(err, iso7816.ErrNotTransmitted) {
				t.Fatal("repository failure attested to frame delivery")
			}
			var decodedPath *fs.PathError
			if errors.As(err, &decodedPath) || errors.Unwrap(err) != nil || strings.Contains(fmt.Sprintf("%v %#v", err, err), privatePath) {
				t.Fatal("repository failure exposed private diagnostics")
			}
		})
	}
}

func TestUnsupportedSnapshotFromRepositoryRecommendsCompatibleBuild(t *testing.T) {
	const privatePath = "private-snapshot-path"
	cause := errors.Join(store.ErrUnsupportedVersion, &fs.PathError{Op: "open", Path: privatePath, Err: fs.ErrPermission})
	err := snapshotOpenError(repositoryError("load snapshot", cause))
	if !errors.Is(err, store.ErrUnsupportedVersion) || !strings.Contains(err.Error(), "compatible or newer piv build") ||
		!strings.Contains(err.Error(), "piv sim create") || strings.Contains(err.Error(), privatePath) {
		t.Fatal("repository version failure did not provide safe recovery guidance")
	}
	message, hint := simdiag.Describe(cause)
	if !strings.Contains(message, "unsupported version") || !strings.Contains(hint, "compatible or newer piv build") ||
		strings.Contains(message+hint, privatePath) {
		t.Fatal("snapshot diagnostic exposed repository details or omitted the fallback reason")
	}
}
