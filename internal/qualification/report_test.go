package qualification

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEvidenceArchive(t *testing.T) {
	for _, tool := range []string{"YubiKey", "Fusion"} {
		t.Run(tool, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "new")
			b, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := New(dir); err == nil {
				t.Fatal("reused directory")
			}
			if err := b.Emit(Event{CaseID: "A", Stage: "S1", Type: "observation", Data: struct{}{}}); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"../outside.json", "manifest.json", "log.txt", "/outside.json"} {
				if err := b.Artifact(name, struct{}{}); err == nil {
					t.Fatalf("unsafe artifact %q", name)
				}
			}
			if err := b.Artifact("object-list.json", struct{}{}); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "unrelated.json"), []byte("LOCAL ONLY"), 0600); err != nil {
				t.Fatal(err)
			}
			rows := []Row{
				{ID: "A", Selected: true, Outcome: "PASS", Signature: "UNVERIFIED", MGM: 1},
				{ID: "B", Selected: true, Outcome: "SKIPPED", Failure: "UNMODELED"},
				{ID: "C", Selected: true, Outcome: "FAIL", Remaining: "POSSIBLE", Slot: "95"},
				{ID: "D", Selected: true, Outcome: "NOT_RUN"},
				{ID: "E", Selected: false, Outcome: "NOT_RUN"},
			}
			m := NewManifest(tool, "S1", "STOPPED", "TRANSPORT", Backend{Name: "sim"}, rows)
			if m.Passed != 1 || m.Skipped != 1 || m.Failed != 1 || m.NotRun != 1 || m.Selected != 4 || m.ActualMGM != 1 || len(m.PossiblyRemaining) != 1 {
				t.Fatalf("wrong manifest %+v", m)
			}
			if err := b.Finish(m, rows, SyncDirectory, nil); err != nil {
				t.Fatal(err)
			}
			if err := b.Archive(); err != nil {
				t.Fatal(err)
			}
			if err := b.Archive(); err == nil {
				t.Fatal("overwrote archive")
			}
			path := filepath.Join(dir, "evidence.zip")
			z, err := zip.OpenReader(path)
			if err != nil {
				t.Fatal(err)
			}
			defer z.Close()
			if runtime.GOOS != "windows" {
				for _, name := range []string{path, dir} {
					info, err := os.Stat(name)
					if err != nil || info.Mode().Perm()&0077 != 0 {
						t.Fatal("evidence is not private")
					}
				}
			}
			if len(z.File) != 5 {
				t.Fatal("unexpected archive size")
			}
			for _, item := range z.File {
				f, err := item.Open()
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(f)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				switch item.Name {
				case "manifest.json":
					var got Manifest
					if json.Unmarshal(data, &got) != nil || got.Schema != 2 || got.Tool != tool || got.Status != "STOPPED" {
						t.Fatal("bad manifest")
					}
				case "events.jsonl":
					var event Event
					if json.Unmarshal(data, &event) != nil || event.Seq != 1 {
						t.Fatal("bad sequence")
					}
				case "matrix.csv":
					lines, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
					if err != nil || len(lines) != 6 || lines[0][6] != "outcome" || lines[2][6] != "SKIPPED" {
						t.Fatal("bad matrix")
					}
				case "summary.md":
					if !bytes.Contains(data, []byte("signature unverified")) || !bytes.Contains(data, []byte("95")) {
						t.Fatal("missing warning")
					}
				case "object-list.json":
				default:
					t.Fatalf("included unexpected file %q", item.Name)
				}
			}
		})
	}
}
