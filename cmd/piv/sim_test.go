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

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/piv"
)

type forbiddenPhysicalFactory struct{ calls atomic.Int32 }

func (f *forbiddenPhysicalFactory) NewContext() (app.CardContext, error) {
	f.calls.Add(1)
	return nil, errors.New("physical context called")
}

func TestVirtualCardAttestationAlgorithmFlag(t *testing.T) {
	root := t.TempDir()
	lab := filepath.Join(root, "cards")
	spec := filepath.Join(root, "spec.json")
	if err := os.WriteFile(spec, []byte(`{"model":"yubikey-5c-nfc-5.4.3","attestationAlgorithm":"p256"}`), 0600); err != nil {
		t.Fatal(err)
	}

	targets := app.NewTargetResolver(&forbiddenPhysicalFactory{}, nil, nil, nil)
	cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
	if err := executeCLI(cli, "sim", "create", "--store", lab, "--id", "attestation",
		"--from", spec, "--attestation-algorithm", "mldsa87"); err != nil {
		t.Fatalf("create virtual card: %v (stdout %s, stderr %s)", err, stdout, stderr)
	}

	out := filepath.Join(root, "attestation.der")
	cli, stdout, stderr = newTestCLI(t, targets, bytes.NewReader(nil))
	if err := executeCLI(cli, "--sim-store", lab, "--sim-id", "attestation",
		"cert", "export", "f9", "--format", "der", "--out", out); err != nil {
		t.Fatalf("export attestation issuer: %v (stdout %s, stderr %s)", err, stdout, stderr)
	}
	der, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	public, err := piv.CertificatePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	algorithm, err := piv.PublicKeyAlgorithm(public)
	if err != nil || algorithm != piv.AlgMLDSA87 {
		t.Fatalf("attestation issuer algorithm = %02X (%v), want ML-DSA-87", algorithm, err)
	}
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
	for _, version := range []string{"1", "2"} {
		payload := []byte(`{"stateVersion":` + version + `,"profile":{"ReaderName":"private-snapshot-marker"}}`)
		legacy, _, err := dir.Create(t.Context(), "legacy-"+version, payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := legacy.Close(); err != nil {
			t.Fatal(err)
		}
	}
	unreadable := filepath.Join(root, "unreadable.json")
	device, err := sim.Create(t.Context(), dir, "unreadable", sim.Spec{Model: "yubikey-neo-3.4.9"}, nil)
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
		{"legacy-1", []string{"sim", "inspect", "--store", root, "--id", "legacy-1"}, "unsupported-capability", 4},
		{"legacy-2", []string{"sim", "inspect", "--store", root, "--id", "legacy-2"}, "unsupported-capability", 4},
		{"unreadable", []string{"sim", "inspect", "--store", root, "--id", "unreadable"}, "io-error", 8},
		{"store-path", []string{"sim", "list", "--store", filepath.Join(root, "corrupt.json", "lab")}, "io-error", 8},
		{"invalid-id", []string{"sim", "inspect", "--store", root, "--id", "../invalid"}, "usage-error", 1},
		{"missing-flag", []string{"sim", "inspect", "--store", root}, "usage-error", 1},
		{"selected-held", []string{"devices", "--sim-store", root, "--sim-id", "held"}, "operation-refused", 6},
		{"selected-legacy-1", []string{"devices", "--sim-store", root, "--sim-id", "legacy-1"}, "unsupported-capability", 4},
		{"selected-legacy-2", []string{"devices", "--sim-store", root, "--sim-id", "legacy-2"}, "unsupported-capability", 4},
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
				_, version, legacy := strings.Cut(tc.name, "legacy-")
				recreate := legacy || tc.name == "corrupt"
				output := stdout.String() + stderr.String()
				if strings.Contains(output, "private-snapshot-marker") {
					t.Fatal("repository error exposed snapshot contents")
				}
				if legacy && (!strings.Contains(output, "legacy snapshot format version "+version) || strings.Contains(output, "compatible or newer piv build")) {
					t.Fatal("legacy snapshot diagnostic omitted its version or recommended a build change")
				}
				if jsonOutput {
					var result struct{ Error app.CLIError }
					if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || result.Error.Code != tc.code {
						t.Fatalf("JSON error = %s, %v, want %s", stdout, err, tc.code)
					}
					if recreate && !strings.Contains(result.Error.Hint, "recreate the virtual card with piv sim create") {
						t.Fatal("JSON error omitted the recreation hint")
					}
				} else if stdout.Len() != 0 || !strings.HasPrefix(stderr.String(), "Error: ") {
					t.Fatalf("human output = %q, %q", stdout, stderr)
				} else if recreate && !strings.Contains(stderr.String(), "recreate the virtual card with piv sim create") {
					t.Fatal("text error omitted the recreation hint")
				}
			}
		})
	}
	if calls := physical.calls.Load(); calls != 0 {
		t.Fatalf("store errors reached the physical backend %d times", calls)
	}
}

func TestVirtualCardSnapshotDiagnostics(t *testing.T) {
	const privateMarker = "private-snapshot-marker"
	root := filepath.Join(t.TempDir(), "lab")
	dir, err := store.OpenDir(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	device, err := sim.Create(t.Context(), dir, "seed", sim.Spec{Model: "yubikey-neo-3.4.9"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	lease, err := dir.Open(t.Context(), "seed")
	if err != nil {
		t.Fatal(err)
	}
	_, saved, loadErr := lease.Load()
	if err := errors.Join(loadErr, lease.Close()); err != nil {
		t.Fatal(err)
	}

	encodedMarker := base64.StdEncoding.EncodeToString([]byte(privateMarker))
	badState := func(field string) []byte {
		t.Helper()
		i := bytes.Index(saved, []byte(`"`+field+`":`))
		original := []byte(`"slot9a-cert":{"Present":false,"Data":null}`)
		if i < 0 || !bytes.Contains(saved[i:], original) {
			t.Fatal("fixture is missing the expected cell")
		}
		changed := []byte(`"slot9a-cert":{"Present":false,"Data":"` + encodedMarker + `"}`)
		return append(bytes.Clone(saved[:i]), bytes.Replace(saved[i:], original, changed, 1)...)
	}
	unknownModel := bytes.Replace(saved, []byte(`"model":"yubikey-neo-3.4.9"`), []byte(`"model":"`+privateMarker+`-3.4.9"`), 1)
	if bytes.Equal(unknownModel, saved) {
		t.Fatal("fixture is missing the expected model ID")
	}
	if err := os.WriteFile(filepath.Join(root, "store-version.json"), []byte(`{"version":99}`), 0600); err != nil {
		t.Fatal(err)
	}
	physical := &forbiddenPhysicalFactory{}
	targets := app.NewTargetResolver(physical, nil, nil, nil)
	for _, tc := range []struct {
		id, reason, code string
		payload          []byte
		exit             int
		compatibleBuild  bool
	}{
		{"future", "unsupported state version", "unsupported-capability", []byte(`{"stateVersion":99,"marker":"` + privateMarker + `"}`), 4, true},
		{"unknown-model", "model ID is unknown to this build", "unsupported-capability", unknownModel, 4, true},
		{"store-version", "snapshot has an unsupported version", "unsupported-capability", nil, 4, true},
		{"initial-state", "initial state is incompatible with its model", "io-error", badState("initial"), 8, false},
		{"current-state", "current state is incompatible with its model", "io-error", badState("current"), 8, false},
	} {
		t.Run(tc.id, func(t *testing.T) {
			if tc.payload != nil {
				lease, _, err := dir.Create(t.Context(), tc.id, tc.payload)
				if err != nil {
					t.Fatal(err)
				}
				if err := lease.Close(); err != nil {
					t.Fatal(err)
				}
			}
			for _, jsonOutput := range []bool{true, false} {
				cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
				args := []string{"sim", "inspect", "--store", root, "--id", tc.id}
				if jsonOutput {
					args = append(args, "--json")
				}
				var exitErr *app.ExitError
				if err := executeCLI(cli, args...); !errors.As(err, &exitErr) || exitErr.Code != tc.exit {
					t.Fatalf("exit = %v, want %d", err, tc.exit)
				}
				output := stdout.String() + stderr.String()
				if strings.Contains(output, root) || strings.Contains(output, privateMarker) || strings.Contains(output, encodedMarker) {
					t.Fatal("snapshot diagnostic exposed a private path or snapshot contents")
				}
				message, hint := stderr.String(), stderr.String()
				if jsonOutput {
					var result struct{ Error app.CLIError }
					if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || result.Error.Code != tc.code || stderr.Len() != 0 {
						t.Fatalf("unexpected JSON error output, code %q, decode error %v", result.Error.Code, err)
					}
					message, hint = result.Error.Message, result.Error.Hint
				} else if stdout.Len() != 0 || !strings.HasPrefix(message, "Error: ") {
					t.Fatal("unexpected text error output")
				}
				if !strings.Contains(message, tc.reason) || !strings.Contains(hint, "recreate the virtual card with piv sim create") ||
					strings.Contains(hint, "try a compatible or newer piv build") != tc.compatibleBuild {
					t.Fatal("snapshot diagnostic omitted the specific reason or applicable recovery guidance")
				}
			}
		})
	}
	if calls := physical.calls.Load(); calls != 0 {
		t.Fatalf("snapshot errors reached the physical backend %d times", calls)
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
	check("", true, "sim", "models")
	created, _ := check(initialPIN+"\n"+puk+"\n"+mgm+"\n", true, "sim", "create", "--store", storePath, "--id", "fusion-a", "--model", "safenet-fusion-4.00", "--prompt")
	var card sim.Info
	if err := json.Unmarshal([]byte(created), &card); err != nil || card.ReaderName == "" {
		t.Fatalf("created card omitted its reader name: %s (%v)", created, err)
	}
	check("", true, "sim", "create", "--store", storePath, "--id", "neo-b", "--model", "yubikey-neo-3.4.9")
	if out, _ := check("", true, "sim", "list", "--store", storePath); !strings.Contains(out, `"fusion-a"`) || !strings.Contains(out, `"neo-b"`) {
		t.Fatalf("missing card ID: %s", out)
	}
	if out, diagnostics := check("", true, append(fusion, "devices")...); !strings.Contains(out, "Fusion") || !strings.Contains(diagnostics, "Emulator: fusion-a") || strings.Contains(out, "physical reader") {
		t.Fatalf("expected explicitly marked virtual reader: %s %s", out, diagnostics)
	}
	check("", true, append(fusion, "pin", "status", "--reader", card.ReaderName)...)
	if out, _ := check("", false, append(fusion, "pin", "status", "--reader", "another reader")...); !strings.Contains(out, `"reader-not-found"`) {
		t.Fatalf("expected the explicit reader selection to be rejected: %s", out)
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
	check("", true, append(neo, "diag", "object", "list")...)
	out, _ = check("", false, append(fusion, "diag", "object", "read", "FFF324")...)
	if !strings.Contains(out, `"unsupported-capability"`) || !strings.Contains(out, "does not model") {
		t.Fatalf("model gap was not distinguished from an absent object: %s", out)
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
