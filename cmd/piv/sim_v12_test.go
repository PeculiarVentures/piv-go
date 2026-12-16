//go:build darwin || linux

package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
)

func TestVirtualYubiKey5NativeKeyLifecycle(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cards")
	physical := &forbiddenPhysicalFactory{}
	targets := app.NewTargetResolver(physical, nil, nil, nil)
	run := func(input string, args ...string) []byte {
		t.Helper()
		cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader([]byte(input)))
		if err := executeCLI(cli, append(args, "--json")...); err != nil {
			t.Fatalf("%v: %v (%s) %s", args, err, stdout, stderr)
		}
		return stdout.Bytes()
	}
	run("", "sim", "create", "--store", root, "--id", "yk57", "--image", "yubikey5c-nfc-5-7-3-public@1", "--factory")
	target := []string{"--sim-store", root, "--sim-id", "yk57"}
	const managementKey = "010203040506070801020304050607080102030405060708\n"
	run(managementKey, append(target, "key", "generate", "9a", "--alg", "ed25519", "--mgm-stdin")...)
	var response struct {
		Result struct {
			Deletion adapters.KeyDeletionResult `json:"deletion"`
		} `json:"result"`
	}
	deleted := run(managementKey, append(target, "key", "delete", "9a", "--mgm-stdin", "--yes")...)
	if err := json.Unmarshal(deleted, &response); err != nil || response.Result.Deletion.Outcome != adapters.KeyDeletionPhysical {
		t.Fatalf("virtual key deletion = %s (%v)", deleted, err)
	}
	if calls := physical.calls.Load(); calls != 0 {
		t.Fatalf("virtual key lifecycle reached the physical backend %d times", calls)
	}
}
