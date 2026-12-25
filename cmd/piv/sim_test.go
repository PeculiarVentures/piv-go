//go:build darwin || linux

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
)

type forbiddenPhysicalFactory struct{ calls atomic.Int32 }

func (f *forbiddenPhysicalFactory) NewContext() (app.CardContext, error) {
	f.calls.Add(1)
	return nil, errors.New("physical context called")
}

func TestVirtualCardStoreErrorContract(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	dir, err := store.OpenDir(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	lease, _, err := dir.Create(t.Context(), "held", []byte("test snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Close() })
	if err := os.WriteFile(filepath.Join(root, "corrupt.json"), []byte("{invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	legacy, _, err := dir.Create(t.Context(), "legacy", []byte(`{"stateVersion":1,"profile":{"ReaderName":"private-snapshot-marker"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(root, "unreadable.json")
	image, err := catalog.Builtin().Image("neo-public@1")
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := sim.FactoryCredentials(image)
	if err != nil {
		t.Fatal(err)
	}
	device, err := sim.Create(t.Context(), dir, "unreadable", image, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadable, 0200); err != nil {
		t.Fatal(err)
	}
	physical := &forbiddenPhysicalFactory{}
	targets := app.NewTargetResolver(physical, nil, nil, nil)
	for _, tc := range []struct {
		name string
		args []string
		code string
		exit int
	}{
		{"missing", []string{"sim", "inspect", "--store", root, "--id", "missing"}, "not-found", 5},
		{"held", []string{"sim", "inspect", "--store", root, "--id", "held"}, "operation-refused", 6},
		{"corrupt", []string{"sim", "inspect", "--store", root, "--id", "corrupt"}, "io-error", 8},
		{"legacy", []string{"sim", "inspect", "--store", root, "--id", "legacy"}, "unsupported-capability", 4},
		{"unreadable", []string{"sim", "inspect", "--store", root, "--id", "unreadable"}, "io-error", 8},
		{"store-path", []string{"sim", "list", "--store", filepath.Join(root, "corrupt.json", "lab")}, "io-error", 8},
		{"invalid-id", []string{"sim", "inspect", "--store", root, "--id", "../invalid"}, "usage-error", 1},
		{"missing-flag", []string{"sim", "inspect", "--store", root}, "usage-error", 1},
		{"selected-held", []string{"devices", "--sim-store", root, "--sim-id", "held"}, "operation-refused", 6},
		{"selected-legacy", []string{"devices", "--sim-store", root, "--sim-id", "legacy"}, "unsupported-capability", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "unreadable" {
				file, err := os.Open(unreadable)
				if err == nil {
					_ = file.Close()
					t.Skip("process can still read the write-only snapshot")
				}
				if !errors.Is(err, os.ErrPermission) {
					t.Fatal(err)
				}
			}
			for _, jsonOutput := range []bool{true, false} {
				args := bytes.NewReader(nil)
				cli, stdout, stderr := newTestCLI(t, targets, args)
				command := tc.args
				if jsonOutput {
					command = append(append([]string(nil), command...), "--json")
				}
				err := executeCLI(cli, command...)
				var exitErr *app.ExitError
				if !errors.As(err, &exitErr) || exitErr.Code != tc.exit {
					t.Fatalf("exit = %v, want %d (stderr: %s)", err, tc.exit, stderr)
				}
				if tc.name == "unreadable" && strings.Contains(stdout.String()+stderr.String(), unreadable) {
					t.Fatal("repository error exposed the snapshot path")
				}
				recreate := tc.name == "legacy" || tc.name == "selected-legacy" || tc.name == "corrupt"
				if strings.Contains(stdout.String()+stderr.String(), "private-snapshot-marker") {
					t.Fatal("repository error exposed snapshot contents")
				}
				if jsonOutput {
					var result struct{ Error app.CLIError }
					if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || result.Error.Code != tc.code {
						t.Fatalf("JSON error = %s, %v, want %s", stdout, err, tc.code)
					}
					if recreate && !strings.Contains(result.Error.Hint, "piv sim create") {
						t.Fatal("JSON error omitted the recreation hint")
					}
				} else if stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), "Error: ") {
					t.Fatalf("human output = %q, %q", stdout, stderr)
				} else if recreate && !strings.Contains(stderr.String(), "piv sim create") {
					t.Fatal("text error omitted the recreation hint")
				}
			}
		})
	}
	if calls := physical.calls.Load(); calls != 0 {
		t.Fatalf("store errors reached the physical backend %d times", calls)
	}
}

func TestUnknownVirtualPublicationHasPriority(t *testing.T) {
	err := errors.Join(store.ErrCorrupt, sim.ErrRepositoryIO, store.ErrCommitUnknown)
	for _, got := range []error{simulatedStoreError(err), new(simExecution).resultError(err)} {
		var cliErr *app.CLIError
		if !errors.As(got, &cliErr) || cliErr.Code != "partial-failure" || cliErr.ExitCode != 7 || !errors.Is(got, store.ErrCommitUnknown) || !strings.Contains(cliErr.Hint, "before retrying") {
			t.Fatalf("unknown publication was not preserved: %+v", got)
		}
	}
}

func TestVirtualCardPreservesNonStoreIOError(t *testing.T) {
	pathErr := &os.PathError{Op: "open", Path: "certificate.pem", Err: os.ErrNotExist}
	err := app.IOError("unable to read certificate input", "check the certificate path", pathErr)
	if got := new(simExecution).resultError(err); got != err {
		t.Fatalf("virtual operation error was replaced: %v", got)
	}
}

func TestVirtualCardCLI(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "lab")
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	config, err := app.NewConfigStore(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Save(app.Config{DefaultReader: "configured physical reader", Adapter: "standard", Trace: "all"}); err != nil {
		t.Fatal(err)
	}
	physical := &forbiddenPhysicalFactory{}
	targets := app.NewTargetResolver(physical, nil, nil, nil)
	t.Setenv("PIV_READER", "physical reader from environment")
	t.Setenv("PIV_ADAPTER", "standard")
	t.Setenv("PIV_TRACE", "all")
	t.Setenv("PIV_PIN", "No!PIN")
	t.Setenv("PIV_NEW_PIN", "No!NEW")

	const (
		initialPIN = "S!m543"
		newPIN     = "T?m681"
		puk        = "P#k12650"
		mgm        = "a070f3b27f81e836d7bb52e0ade8f868"
	)
	check := func(input string, success bool, args ...string) (stdout string, stderr string) {
		t.Helper()
		cli, out, errOut := newTestCLIWithPath(t, configPath, targets, bytes.NewReader([]byte(input)))
		err := executeCLI(cli, append(args, "--json")...)
		if (err == nil) != success {
			t.Fatalf("%v: err=%v, stdout=%s, stderr=%s", args, err, out, errOut)
		}
		if !json.Valid(out.Bytes()) {
			t.Fatalf("%v: invalid JSON output: %s", args, out)
		}
		combined := out.String() + errOut.String()
		for _, secret := range []string{initialPIN, newPIN, puk, mgm, "No!PIN", "No!NEW"} {
			if strings.Contains(combined, secret) || strings.Contains(combined, base64.StdEncoding.EncodeToString([]byte(secret))) || strings.Contains(strings.ToLower(combined), hex.EncodeToString([]byte(secret))) {
				t.Fatalf("%v: output contains a credential", args)
			}
		}
		if strings.Contains(combined, "APDU ->") || strings.Contains(combined, "APDU <-") {
			t.Fatalf("%v: raw APDU output", args)
		}
		return out.String(), errOut.String()
	}
	fusion := []string{"--sim-store", storePath, "--sim-id", "fusion-a"}
	neo := []string{"--sim-store", storePath, "--sim-id", "neo-b"}
	check("", true, "sim", "profiles")
	check(initialPIN+"\n"+puk+"\n"+mgm+"\n", true, "sim", "create", "--store", storePath, "--id", "fusion-a", "--image", "fusion-public@1")
	check("", true, "sim", "create", "--store", storePath, "--id", "neo-b", "--image", "neo-public@1", "--factory")
	if out, _ := check("", true, "sim", "list", "--store", storePath); !strings.Contains(out, `"fusion-a"`) || !strings.Contains(out, `"neo-b"`) {
		t.Fatalf("missing card ID: %s", out)
	}
	if out, diagnostics := check("", true, append(fusion, "devices")...); !strings.Contains(out, "Fusion") || !strings.Contains(diagnostics, "Emulator: fusion-a") || strings.Contains(out, "physical reader") {
		t.Fatalf("expected explicitly marked virtual reader: %s %s", out, diagnostics)
	}
	for _, selected := range [][]string{fusion, neo} {
		check("", true, append(selected, "pin", "status")...)
		check("", true, append(selected, "slot", "list")...)
	}
	if out, _ := check("", true, append(fusion, "doctor")...); !strings.Contains(out, `"virtual-reader"`) || strings.Contains(out, `"pcsc"`) {
		t.Fatalf("expected virtual diagnostics: %s", out)
	}
	out, _ := check("", true, append(fusion, "diag", "object", "list")...)
	var listing struct{ Result app.ObjectListResult }
	if err := json.Unmarshal([]byte(out), &listing); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"5FC102", "5FC107", "0101"} {
		if !slices.ContainsFunc(listing.Result.Objects, func(object app.ObjectRecord) bool {
			return object.Tag == tag && !object.Present
		}) {
			t.Fatalf("expected Fusion object %s to be listed as absent: %s", tag, out)
		}
		if out, _ := check("", false, append(fusion, "diag", "object", "read", tag)...); !strings.Contains(out, `"not-found"`) {
			t.Fatalf("expected a not-found error for absent Fusion object %s: %s", tag, out)
		}
	}
	for _, command := range [][]string{
		append(fusion, "diag", "object", "read", "FFF324"),
		append(neo, "diag", "object", "list"),
	} {
		out, _ := check("", false, command...)
		if !strings.Contains(out, `"unsupported-capability"`) || !strings.Contains(out, "does not model") {
			t.Fatalf("model gap was not distinguished from an absent object: %s", out)
		}
	}
	check(initialPIN+"\n"+newPIN+"\n", true, append(fusion, "pin", "change", "--old-pin-stdin", "--new-pin-stdin")...)
	check(newPIN+"\n", true, append(fusion, "pin", "verify", "--pin-stdin")...)
	check("", true, "sim", "inspect", "--store", storePath, "--id", "fusion-a")
	check("", false, "sim", "restore", "--store", storePath, "--id", "fusion-a", "--confirm-id", "neo-b")
	check("", true, "sim", "restore", "--store", storePath, "--id", "fusion-a", "--confirm-id", "fusion-a")
	check(initialPIN+"\n", true, append(fusion, "pin", "verify", "--pin-stdin")...)
	check("", true, "sim", "delete", "--store", storePath, "--id", "neo-b", "--confirm-id", "neo-b")
	check("", false, append(neo, "devices")...)
	check("", false, "--sim-store=", "devices")
	check("", false, "--sim-store", storePath, "devices")
	check("", false, "devices", "--trace-file", "--sim-id=fusion-a")
	check("", false, append(fusion, "devices", "--trace", "all")...)
	check("", false, append(fusion, "pin", "verify", "--pin-env=PIV_PIN")...)
	if err := os.WriteFile(configPath, []byte("adapter: unrecognized-physical-adapter\ntrace: unrecognized-physical-trace\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check("", true, append(fusion, "devices")...)
	if got := physical.calls.Load(); got != 0 {
		t.Fatalf("virtual mode called the physical factory %d times", got)
	}
	if err := config.Save(app.Config{}); err != nil {
		t.Fatal(err)
	}
	check("", false, "devices")
	if got := physical.calls.Load(); got != 1 {
		t.Fatalf("explicitly non-virtual command opened the physical factory %d times", got)
	}
}
