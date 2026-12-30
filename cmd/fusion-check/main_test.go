package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestQualificationPlan(t *testing.T) {
	counts, mgm := make(map[string]int), make(map[string]int)
	pairs := make(map[testCase]bool)
	for _, tc := range qualificationPlan() {
		if tc.Mode != "" {
			continue
		}
		if tc.Generate && tc.Alg == piv.AlgRSA1024 {
			t.Fatalf("plan includes generation refused by the SDK: %s", tc.id())
		}
		counts[tc.Stage]++
		mgm[tc.Stage] += tc.plannedMGM()
		pair := testCase{Slot: tc.Slot, Alg: tc.Alg, Generate: tc.Generate}
		if pairs[pair] {
			t.Fatalf("duplicate case %s", tc.id())
		}
		pairs[pair] = true
	}
	for stage, expected := range map[string][2]int{
		"S0": {1, 0}, "S1": {1, 2}, "S2": {1, 5}, "S3": {1, 2},
		"S4": {3, 6}, "S5": {6, 12}, "S6": {85, 170}, "S7": {11, 22},
	} {
		if actual := [2]int{counts[stage], mgm[stage]}; actual != expected {
			t.Errorf("%s cases and MGM = %v, want %v", stage, actual, expected)
		}
	}
}

func TestRSA1024FilterIsRejectedBeforeOpeningBackend(t *testing.T) {
	var stdout, stderr bytes.Buffer
	out := filepath.Join(t.TempDir(), "report")
	args := []string{"--out", out, "--stage", "S7", "--slots", "9A", "--alg", "RSA-1024"}
	if code := run(args, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "refused by the SDK") {
		t.Fatalf("run returned %d: %s", code, stderr.String())
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the rejected case created an evidence bundle: %v", err)
	}
}

func TestPhysicalOptionGates(t *testing.T) {
	for _, args := range [][]string{
		{"--reader", "", "--stage", "S1"},
		{"--reader", "Fusion", "--stage", "S1", "--slots", "9D", "--serial", "Ab12"},
		{"--reader", "Fusion", "--stage", "S1", "--slots", "9D", "--allow-write"},
		{"--reader", "Fusion", "--stage", "S1", "--serial", "Ab12", "--allow-write"},
		{"--reader", "Fusion", "--stage", "S1", "--serial", "abc", "--allow-write", "--slots", "9D"},
		{"--slots", "9D"},
		{"--alg", "p256"},
		{"--serial", "Ab12"},
		{"--allow-write"},
		{"--pin", "sentinel"},
		{"--puk=sentinel"},
		{"--mgm=sentinel"},
	} {
		var stdout, stderr bytes.Buffer
		out := filepath.Join(t.TempDir(), "report")
		if code := run(append([]string{"--out", out}, args...), &stdout, &stderr); code != 2 {
			t.Errorf("%v returned %d", args, code)
		}
		if strings.Contains(stdout.String()+stderr.String(), "sentinel") {
			t.Fatal("rejected input was echoed")
		}
		if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("invalid CLI created a bundle: %v", err)
		}
	}
	opts, err := parseOptions([]string{"--out", "new", "--reader", "Fusion", "--stage", "S6", "--serial", "Ab12",
		"--allow-write", "--slots", "95", "--alg", "P-384"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, row := range opts.selectedPlan() {
		if row.Selected {
			ids = append(ids, row.Case.id())
		}
	}
	if strings.Join(ids, " ") != "S6-95-p384" || hex.EncodeToString(opts.serial) != "ab12" {
		t.Errorf("unexpected physical selection %v", ids)
	}
}

func TestSimulatorCLIProducesEvidence(t *testing.T) {
	for _, trial := range []struct {
		stage string
		mgm   int
		flags []string
	}{
		{"S0", 0, nil}, {"S1", 2, nil}, {"S2", 5, nil}, {"S3", 2, nil}, {"S2", 2, []string{"--skip-certificates"}},
	} {
		t.Run(trial.stage+strings.Join(trial.flags, " "), func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "report")
			var stdout, stderr bytes.Buffer
			args := []string{"--out", out}
			if trial.stage != "S0" {
				args = append(args, "--stage", trial.stage)
			}
			args = append(args, trial.flags...)
			if code := run(args, &stdout, &stderr); code != 0 {
				t.Fatalf("run returned %d: %s", code, stderr.String())
			}
			var m manifest
			if err := json.Unmarshal(readReport(t, out, "manifest.json"), &m); err != nil {
				t.Fatal(err)
			}
			if m.Backend.Model != simulatorModel || m.Stage != trial.stage || m.Passed != 1 || m.ActualMGM != trial.mgm || m.Status != "COMPLETE" {
				t.Fatalf("unexpected manifest: %+v", m)
			}
			if count := bytes.Count(readReport(t, out, "matrix.csv"), []byte{'\n'}); count != len(qualificationPlan())+1 {
				t.Errorf("matrix line count = %d, want %d", count, len(qualificationPlan())+1)
			}
			if trial.stage == "S0" {
				summary := readReport(t, out, "summary.md")
				for _, item := range []string{"Admin `v4.00`", "PIN retries `5/5`", "MGM retries `16/16`", "| `83` | Yes | `9000` | `5FC10E`", "`FFF327` empty"} {
					if !bytes.Contains(summary, []byte(item)) {
						t.Errorf("S0 summary omitted %q", item)
					}
				}
				if bytes.Contains(stdout.Bytes(), []byte("Card serial")) {
					t.Error("card serial was sent to nonterminal output")
				}
			}
			events := readReport(t, out, "events.jsonl")
			var first eventRecord
			if err := json.NewDecoder(bytes.NewReader(events)).Decode(&first); err != nil || first.Seq != 1 || first.Type != "case-start" || first.Stage != trial.stage {
				t.Fatalf("invalid initial event %+v, %v", first, err)
			}
			if code := run(args, &stdout, &stderr); code != 1 {
				t.Fatalf("reuse of output directory returned %d", code)
			}
			if !bytes.Equal(events, readReport(t, out, "events.jsonl")) {
				t.Fatal("reuse changed the original evidence")
			}
		})
	}
}

func TestSimulatorStageStopsWithoutRetryOrCleanup(t *testing.T) {
	for _, trial := range []struct {
		name, stage, stop, remaining string
		lastAPDU                     sim.CommandClass
		management, pin              int
		fault                        sim.FaultPoint
	}{
		{"wrong MGM", "S5", "AUTHORIZATION", "", sim.CommandGAResponse, 1, 0, ""},
		{"wrong PIN", "S5", "AUTHORIZATION", "OWNED_KEY", sim.CommandVerify, 1, 1, ""},
		{"lost generation response", "S7", "TRANSPORT", "POSSIBLE_KEY", sim.CommandGenerateKey, 1, 0, sim.FaultDropAfterCommit},
	} {
		t.Run(trial.name, func(t *testing.T) {
			device, cred, err := newSimulatorDevice(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer device.Close()
			switch trial.lastAPDU {
			case sim.CommandGAResponse:
				cred.MGM[0] ^= 0x80
			case sim.CommandVerify:
				cred.PIN = "!" + cred.PIN[1:]
			case sim.CommandGenerateKey:
				if err := device.InjectFault(sim.Fault{Class: trial.lastAPDU, Point: trial.fault, Occurrence: 1}); err != nil {
					t.Fatal(err)
				}
			}
			r, err := newReport(filepath.Join(t.TempDir(), "report"))
			if err != nil {
				t.Fatal(err)
			}
			rows := (options{stage: trial.stage}).selectedPlan()
			cfg := runConfig{Open: func() (piv.Card, error) { return device.Connect() }, Reader: device.Info().ReaderName, Cred: cred}
			failure, _ := runRows(cfg, rows, r)
			m := newManifest(trial.stage, "STOPPED", failure, backendInfo{Name: "sim"}, rows)
			if err := r.finish(m, rows); err != nil {
				t.Fatal(err)
			}
			if failure != trial.stop || m.Failed != 1 || m.NotRun != m.Selected-1 || m.ActualMGM != trial.management {
				t.Fatalf("unexpected failure report %+v", m)
			}
			if trial.remaining == "" {
				if len(m.PossiblyRemaining) != 0 {
					t.Fatalf("rejected MGM left reported test material %+v", m.PossiblyRemaining)
				}
			} else if len(m.PossiblyRemaining) != 1 || m.PossiblyRemaining[0].State != trial.remaining {
				t.Fatalf("remaining = %+v, want %s", m.PossiblyRemaining, trial.remaining)
			}
			var challenges, management, pin int
			var last sim.Event
			for _, event := range device.Events() {
				if event.Kind != "apdu" {
					continue
				}
				last = event
				switch event.Class {
				case sim.CommandGAChallenge:
					challenges++
				case sim.CommandGAResponse:
					management++
				case sim.CommandVerify:
					pin++
				}
			}
			if challenges != trial.management || management != trial.management || pin != trial.pin || last.Class != trial.lastAPDU || last.Fault != trial.fault {
				t.Fatalf("challenge/response/PIN = %d/%d/%d and final APDU %+v", challenges, management, pin, last)
			}
			if trial.fault != "" && last.RevisionAfter <= last.RevisionBefore {
				t.Fatalf("dropped response did not follow a committed write: %+v", last)
			}
			for _, name := range []string{"manifest.json", "matrix.csv", "summary.md", "events.jsonl"} {
				content := readReport(t, r.dir, name)
				if bytes.Contains(content, []byte(cred.PIN)) || bytes.Contains(content, []byte(hex.EncodeToString(cred.MGM))) {
					t.Errorf("%s contains a credential", name)
				}
			}
		})
	}
}

func readReport(t *testing.T, dir, file string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
