package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetDeletionCLIReportsVendorReset(t *testing.T) {
	const reader = "SafeNet eToken Fusion"
	const env = "PIV_TEST_CLI_SLOT_DELETION_MGM"
	t.Setenv(env, "01020304050607080102030405060708")
	for _, tc := range []struct {
		name   string
		args   []string
		dryRun bool
		json   bool
	}{
		{"delete preview", []string{"key", "delete", "9c", "--dry-run", "--json"}, true, true},
		{"delete apply", []string{"key", "delete", "9c", "--yes", "--json"}, false, true},
		{"reset apply", []string{"setup", "reset-slot", "9c", "--yes"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := safenet.NewDeleteKeyEmulatorCard()
			targets := app.NewTargetResolver(fakeCardContextFactory{
				builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
			}, nil, bytes.NewReader(nil), io.Discard)
			cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
			args := append(tc.args, "--reader", reader, "--non-interactive", "--mgm-env", env)
			if err := executeCLI(cli, args...); err != nil {
				t.Fatalf("deletion CLI: %v, stdout = %q, stderr = %q", err, stdout, stderr)
			}
			if !tc.json {
				if stdout.Len() != 0 || !strings.Contains(stderr.String(), "slot key and public objects cleared by vendor reset") {
					t.Fatalf("stdout = %q, stderr = %q", stdout, stderr)
				}
				return
			}
			var envelope commandEnvelope
			if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			var result app.MutationResult
			if err := json.Unmarshal(envelope.Result, &result); err != nil {
				t.Fatal(err)
			}
			if tc.dryRun {
				if result.Changed || result.DeletionPlan == nil || result.DeletionPlan.Slot != piv.SlotSignature || result.DeletionPlan.Strategy != adapters.KeyDeletionVendorReset {
					t.Fatalf("preview = %+v", result)
				}
			} else if !result.Changed || result.Deletion == nil || result.Deletion.Outcome != adapters.KeyDeletionPhysical ||
				result.Deletion.Strategy != adapters.KeyDeletionVendorReset || result.Deletion.PrivateKeyState != adapters.SlotStateAbsent {
				t.Fatalf("result = %+v", result)
			}
		})
	}
}
