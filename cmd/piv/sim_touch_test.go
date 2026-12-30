//go:build darwin || linux

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
)

func TestVirtualYubiKeyTouchManagementKeyRotation(t *testing.T) {
	for _, tc := range []struct{ model, algorithm string }{
		{"yubikey-4-4.2.8", "3des"},
		{"yubikey-5c-nfc-5.4.3", "3des"},
		{"yubikey-5c-nfc-5.4.3", "aes192"},
	} {
		t.Run(tc.model+"/"+tc.algorithm, func(t *testing.T) {
			testVirtualTouchRotation(t, tc.model, tc.algorithm)
		})
	}
}

func testVirtualTouchRotation(t *testing.T, model, algorithm string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "cards")
	physical := &forbiddenPhysicalFactory{}
	targets := app.NewTargetResolver(physical, nil, nil, nil)
	run := func(input string, wantSuccess bool, args ...string) {
		t.Helper()
		cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader([]byte(input)))
		err := executeCLI(cli, append(args, "--json")...)
		if (err == nil) != wantSuccess || !json.Valid(stdout.Bytes()) {
			t.Fatalf("%v: success=%t, want %t, error=%v, stdout=%s, stderr=%s",
				args, err == nil, wantSuccess, err, stdout, stderr)
		}
		if !wantSuccess {
			var failure struct{ Error app.CLIError }
			if err := json.Unmarshal(stdout.Bytes(), &failure); err != nil || failure.Error.Code != "authentication-failed" {
				t.Fatalf("%v: expected authentication failure, got %s (%v)", args, stdout, err)
			}
		}
	}
	run("", true, "sim", "create", "--store", root, "--id", "touch-card", "--model", model)
	selected := []string{"--sim-store", root, "--sim-id", "touch-card"}
	kit, err := sim.FactoryCredentials(model)
	if err != nil {
		t.Fatal(err)
	}
	factory := hex.EncodeToString(kit.MGM()) + "\n"
	replacementKey := kit.MGM()
	replacementKey[0] ^= 0xf0
	replacementKey[8] ^= 0xc0
	replacementKey[16] ^= 0xa0
	replacement := hex.EncodeToString(replacementKey) + "\n"
	rotate := append(selected, "mgm", "rotate", "--alg", "3des", "--new-alg", algorithm, "--current-stdin", "--new-stdin", "--yes", "--touch", "--sim-touch")
	verify := append(selected, "mgm", "verify", "--alg", algorithm, "--stdin")
	restore := append(selected, "mgm", "rotate", "--alg", algorithm, "--new-alg", "3des", "--current-stdin", "--new-stdin", "--yes", "--sim-touch")

	run(factory+replacement, true, rotate...)
	run(replacement, false, verify...)
	run(replacement, true, append(verify, "--sim-touch")...)
	run(factory, false, append(verify, "--sim-touch")...)
	run(replacement+factory, true, restore...)
	run(factory, true, append(selected, "mgm", "verify", "--alg", "3des", "--stdin")...)
	if got := physical.calls.Load(); got != 0 {
		t.Fatalf("virtual management key rotation reached the physical backend %d times", got)
	}
}

func TestVirtualTouchRequiresVirtualTarget(t *testing.T) {
	for _, args := range [][]string{
		{"info", "--sim-touch"},
		{"info", "--trace-file", "--sim-touch"},
	} {
		physical := &forbiddenPhysicalFactory{}
		targets := app.NewTargetResolver(physical, nil, nil, nil)
		cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
		err := executeCLI(cli, append(args, "--json")...)
		var exitErr *app.ExitError
		if !errors.As(err, &exitErr) || exitErr.Code != 1 || !strings.Contains(stdout.String(), "virtual mode requires both --sim-store and --sim-id") {
			t.Fatalf("%v: %v, stdout=%s, stderr=%s", args, err, stdout, stderr)
		}
		if got := physical.calls.Load(); got != 0 {
			t.Fatalf("--sim-touch without a selection reached the physical backend %d times", got)
		}
	}
}
