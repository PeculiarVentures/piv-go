package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestFinishRecordsDirectorySyncFailureInBothReports(t *testing.T) {
	for _, name := range []string{"bundle", "parent"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := filepath.Join(parent, "bundle")
			r, err := newReport(dir)
			if err != nil {
				t.Fatal(err)
			}
			failPath := dir
			if name == "parent" {
				failPath = parent
			}
			syncFailure := errors.New("synthetic directory sync failure")
			var synced []string
			syncDir := func(path string) error {
				synced = append(synced, path)
				for _, file := range []string{"summary.md", "manifest.json"} {
					info, err := os.Stat(filepath.Join(dir, file))
					if err != nil {
						t.Error(err)
					} else if info.Size() != 0 {
						t.Errorf("%s was written before directory sync", file)
					}
				}
				if path == failPath {
					return syncFailure
				}
				return nil
			}
			m := newManifest("S1", "COMPLETE", "", backendInfo{Name: "sim"}, nil)
			if err := r.finishWithSync(m, nil, syncDir); !errors.Is(err, syncFailure) {
				t.Fatalf("finish error = %v, expected directory sync failure", err)
			}
			if !slices.Equal(synced, []string{dir, parent}) {
				t.Fatalf("synced directories = %v", synced)
			}

			data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			var final manifest
			if err := json.Unmarshal(data, &final); err != nil {
				t.Fatal(err)
			}
			if final.Status != "STOPPED" || final.Failure != "OUTPUT" {
				t.Fatalf("manifest status = %s, failure = %s", final.Status, final.Failure)
			}
			summary, err := os.ReadFile(filepath.Join(dir, "summary.md"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(summary, []byte("`STOPPED`")) || !bytes.Contains(summary, []byte("`OUTPUT`")) {
				t.Fatalf("summary does not report the directory sync failure: %s", summary)
			}
		})
	}
}
