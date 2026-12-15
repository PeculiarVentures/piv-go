//go:build darwin || linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
)

func TestVirtualYubiKey4CredentialRefusal(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cards")
	physical := &forbiddenPhysicalFactory{}
	targets := app.NewTargetResolver(physical, nil, nil, nil)
	run := func(input string, wantExit int, args ...string) []byte {
		t.Helper()
		cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader([]byte(input)))
		err := executeCLI(cli, append(args, "--json")...)
		if wantExit == 0 {
			if err != nil {
				t.Fatalf("%v: %v (%s) %s", args, err, stdout, stderr)
			}
		} else {
			var exitErr *app.ExitError
			if !errors.As(err, &exitErr) || exitErr.Code != wantExit {
				t.Fatalf("%v: exit %v, want %d (%s) %s", args, err, wantExit, stdout, stderr)
			}
		}
		if !json.Valid(stdout.Bytes()) {
			t.Fatalf("%v: invalid response %s", args, stdout)
		}
		return stdout.Bytes()
	}
	var info sim.Info
	created := run("", 0, "sim", "create", "--store", root, "--id", "yk4", "--image", "yubikey4-public@1", "--factory")
	if err := json.Unmarshal(created, &info); err != nil || info.ProfileID != "yubikey4-4-2-8@1" || info.Counters["pin"].Left != 3 {
		t.Fatalf("created virtual card = %+v (%v)", info, err)
	}
	selected := []string{"--sim-store", root, "--sim-id", "yk4"}
	rejected := run("271920\n749128\n", 3, append(selected, "pin", "change", "--old-pin-stdin", "--new-pin-stdin")...)
	var result struct{ Error app.CLIError }
	if err := json.Unmarshal(rejected, &result); err != nil || result.Error.Code != "authentication-failed" || !strings.Contains(result.Error.Hint, "2 retries") {
		t.Fatalf("wrong PIN response = %s (%v)", rejected, err)
	}
	inspected := run("", 0, "sim", "inspect", "--store", root, "--id", "yk4")
	if err := json.Unmarshal(inspected, &info); err != nil || info.Counters["pin"].Left != 2 {
		t.Fatalf("persisted PIN counter = %+v (%v)", info.Counters["pin"], err)
	}
	run("123456\n", 0, append(selected, "pin", "verify", "--pin-stdin")...)
	run("", 0, append(selected, "info", "--sections", "summary,credentials,slots")...)
	if calls := physical.calls.Load(); calls != 0 {
		t.Fatalf("virtual YubiKey reached the physical backend %d times", calls)
	}
}
