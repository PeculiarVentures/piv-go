package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestPersistentStopMarker(t *testing.T) {
	configDir := t.TempDir()
	path := stopMarkerPath(configDir, []byte{0xAB, 0x12, 0x3F})
	type attempt struct {
		marker *stopMarker
		err    error
	}
	ready := make(chan struct{})
	results := make(chan attempt, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-ready
			marker, err := acquireStopMarker(path, syncDirectory)
			results <- attempt{marker, err}
		}()
	}
	close(ready)
	var previous *stopMarker
	for i := 0; i < 2; i++ {
		result := <-results
		if result.err == nil && previous == nil {
			previous = result.marker
		} else if !errors.Is(result.err, errPreviouslyStopped) {
			t.Fatalf("concurrent marker result %+v", result)
		}
	}
	if previous == nil {
		t.Fatal("no caller reserved the marker")
	}
	if err := checkStopMarker(path); !errors.Is(err, errPreviouslyStopped) {
		t.Fatalf("fresh lookup did not detect the existing reservation: %v", err)
	}
	other, err := acquireStopMarker(stopMarkerPath(configDir, []byte{1}), syncDirectory)
	if err != nil {
		t.Fatalf("different serial blocked: %v", err)
	}
	if err := other.release(syncDirectory); err != nil {
		t.Fatal(err)
	}
	if err := previous.release(syncDirectory); err != nil {
		t.Fatal(err)
	}
	fresh, err := acquireStopMarker(path, syncDirectory)
	if err != nil {
		t.Fatalf("clean release did not permit a fresh reservation: %v", err)
	}
	if err := fresh.release(syncDirectory); err != nil {
		t.Fatal(err)
	}
}

func TestStopMarkerRollbackPreservesReplacement(t *testing.T) {
	configDir := t.TempDir()
	path := stopMarkerPath(configDir, []byte{1})
	injected := errors.New("injected directory sync failure")
	for _, replace := range []bool{false, true} {
		calls := 0
		_, err := acquireStopMarker(path, func(dir string) error {
			calls++
			if calls != 1 {
				return nil
			}
			if dir != filepath.Dir(path) {
				t.Fatalf("synced unrelated directory %s", dir)
			}
			if replace {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			return injected
		})
		if !errors.Is(err, injected) {
			t.Fatalf("expected an acquisition failure, got %v", err)
		}
		files, err := os.ReadDir(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		if !replace && len(files) != 0 {
			t.Fatalf("failed acquisition left files %v", files)
		}
		if replace && (len(files) != 1 || string(readReport(t, filepath.Dir(path), filepath.Base(path))) != "replacement") {
			t.Fatal("failed acquisition disturbed another marker")
		}
	}
}

func TestSimulatedPhysicalStopMarker(t *testing.T) {
	for _, tt := range []struct {
		name, failure string
		stage         string
		marker        bool
		mgm           int
	}{
		{name: "existing marker", failure: "STOP_MARKER", marker: true},
		{name: "interrupted prompt", failure: "INTERRUPTED"},
		{name: "no card", failure: "TRANSPORT"},
		{name: "serial mismatch", failure: "IDENTITY"},
		{name: "missing certificate profile", failure: "PROFILE", stage: "S2"},
		{name: "lower retry count", failure: "COUNTER"},
		{name: "lost race", failure: "STOP_MARKER", marker: true},
		{name: "cannot sync marker", failure: "STOP_MARKER"},
		{name: "clean run", mgm: 2},
		{name: "clean before report failure", failure: "OUTPUT", mgm: 2},
		{name: "next preflight failed", failure: "TRANSPORT", stage: "S5", mgm: 2},
		{name: "MGM rejected", failure: "AUTHORIZATION", marker: true, mgm: 1},
		{name: "PIN rejected", failure: "AUTHORIZATION", marker: true, mgm: 1},
		{name: "lost write response", failure: "TRANSPORT", stage: "S3", marker: true, mgm: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			device, cfg := lifecycleFixture(t)
			serial := fmt.Appendf(nil, "%08X", device.Info().Serial)
			if tt.name == "serial mismatch" {
				serial = []byte("wrong expected card")
			}
			configDir := t.TempDir()
			path := stopMarkerPath(configDir, serial)
			stage := tt.stage
			if stage == "" {
				stage = "S1"
			}
			out := filepath.Join(t.TempDir(), "evidence")
			opts := options{stage: stage, out: out, reader: cfg.Reader, serial: serial}
			rows := opts.selectedPlan()
			report, err := newReport(out)
			if err != nil {
				t.Fatal(err)
			}
			if tt.name == "lower retry count" {
				conn, err := cfg.Open()
				if err != nil {
					t.Fatal(err)
				}
				client := piv.NewClient(conn)
				if err := client.Select(); err != nil {
					t.Fatal(err)
				}
				if err := client.VerifyPIN("!" + cfg.Cred.PIN[1:]); err == nil {
					t.Fatal("simulator accepted incorrect PIN")
				}
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if tt.name == "lost write response" {
				if err := device.InjectFault(sim.Fault{Class: sim.CommandGenerateKey, Point: sim.FaultDropAfterCommit, Occurrence: 1}); err != nil {
					t.Fatal(err)
				}
			}
			from := len(device.Events())
			if tt.name == "existing marker" {
				if _, err := acquireStopMarker(path, syncDirectory); err != nil {
					t.Fatal(err)
				}
			}
			var prompts, opens, markerSyncs int
			env := physicalEnvironment{
				configDir: func() (string, error) { return configDir, nil },
				open: func(string) (*backend, error) {
					return &backend{reader: cfg.Reader, info: backendInfo{Name: "pcsc"}, open: func() (piv.Card, error) {
						opens++
						if tt.name == "no card" {
							return nil, errCardTransport
						}
						for _, row := range rows {
							if tt.name == "next preflight failed" && row.Outcome == "PASS" {
								return nil, errCardTransport
							}
						}
						card, err := cfg.Open()
						if err == nil && tt.name == "missing certificate profile" {
							card = &labelOverrideCard{Card: card, reply: []byte{0x6A, 0x82}}
						}
						return card, err
					}, close: func() error {
						if tt.name == "clean before report failure" {
							if err := report.events.Close(); err != nil {
								t.Fatal(err)
							}
						}
						return nil
					}}, nil
				},
				readCredentials: func(io.Writer) (credentials, error) {
					prompts++
					if err := checkStopMarker(path); err != nil {
						t.Fatalf("marker created before prompt: %v", err)
					}
					if tt.name == "interrupted prompt" {
						return credentials{}, errCredentialInterrupted
					}
					if tt.name == "lost race" {
						if _, err := acquireStopMarker(path, syncDirectory); err != nil {
							t.Fatal(err)
						}
					}
					cred := cfg.Cred
					if tt.name == "MGM rejected" {
						cred.MGM[0] ^= 0x80
					}
					if tt.name == "PIN rejected" {
						cred.PIN = "!" + cred.PIN[1:]
					}
					return cred, nil
				},
				syncDir: func(dir string) error {
					if err := checkStopMarker(path); errors.Is(err, errPreviouslyStopped) {
						markerSyncs++
						assertReadOnly(t, device, from)
					}
					if tt.name == "cannot sync marker" {
						return errors.New("injected sync failure")
					}
					return syncDirectory(dir)
				},
			}
			var stdout, stderr bytes.Buffer
			code := runSelected(opts, rows, report, &stdout, &stderr, env)
			var m manifest
			if err := json.Unmarshal(readReport(t, out, "manifest.json"), &m); err != nil {
				t.Fatal(err)
			}
			if m.Failure != tt.failure || m.ActualMGM != tt.mgm || (code == 0) != (tt.failure == "") {
				t.Fatalf("exit %d, manifest %+v, stderr %s", code, m, &stderr)
			}
			if tt.name == "existing marker" && (prompts != 0 || opens != 0) || tt.name == "interrupted prompt" && opens != 0 {
				t.Fatalf("unexpected prompts or connections: %d/%d", prompts, opens)
			}
			if tt.mgm == 0 {
				assertReadOnly(t, device, from)
			} else if markerSyncs != 3 {
				t.Fatalf("wanted one durable reservation, got %d marker directory syncs", markerSyncs)
			}
			if tt.marker != errors.Is(checkStopMarker(path), errPreviouslyStopped) || tt.marker != strings.Contains(stderr.String(), path) {
				t.Fatalf("marker presence or local path disclosure differs from expected %t. stderr %s", tt.marker, &stderr)
			}
			for _, file := range []string{"events.jsonl", "matrix.csv", "manifest.json", "summary.md"} {
				if bytes.Contains(readReport(t, out, file), []byte(path)) {
					t.Errorf("marker location leaked into %s", file)
				}
			}
		})
	}
}

func TestHiddenInputEditingAndInterrupt(t *testing.T) {
	input := strings.NewReader("ab\x7fc\r\nxy\x08q\x1b[3~z\ncredential\x03")
	read := func(context.Context) (byte, error) { return input.ReadByte() }
	var afterCR bool
	for _, want := range []string{"ac", "xz"} {
		actual, err := readSecretLine(t.Context(), read, 8, &afterCR)
		if err != nil || string(actual) != want {
			t.Fatalf("editing returned %q, %v, want %q", actual, err, want)
		}
	}
	if _, err := readSecretLine(t.Context(), read, 8, &afterCR); !errors.Is(err, errCredentialInterrupted) {
		t.Fatal("control-C did not interrupt hidden input")
	}
	for _, input := range []string{"ab\x1b[C\n", "123456789\n"} {
		input := strings.NewReader(input)
		read := func(context.Context) (byte, error) { return input.ReadByte() }
		if _, err := readSecretLine(t.Context(), read, 8, &afterCR); err == nil {
			t.Fatal("invalid terminal input was accepted")
		}
	}
}
