package sim_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
)

func TestSnapshotOpenChecksVersionsAndStoredInvariants(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
		want   error
	}{
		{"state version", func(s map[string]any) { s["stateVersion"] = 2 }, store.ErrUnsupportedVersion},
		{"driver version", func(s map[string]any) {
			s["profile"].(map[string]any)["Driver"] = "yubikey@9"
		}, store.ErrUnsupportedVersion},
		{"duplicate address", func(s map[string]any) {
			p := s["profile"].(map[string]any)
			bindings := p["Bindings"].([]any)
			p["Bindings"] = append(bindings, bindings[0])
		}, store.ErrCorrupt},
		{"incompatible retry limits", func(s map[string]any) {
			s["current"].(map[string]any)["PIN"].(map[string]any)["Max"] = 4
		}, store.ErrCorrupt},
		{"null cell", func(s map[string]any) {
			s["current"].(map[string]any)["Cells"].(map[string]any)["slot9c-cert"] = nil
		}, store.ErrCorrupt},
		{"omitted cell field", func(s map[string]any) {
			cell := s["current"].(map[string]any)["Cells"].(map[string]any)["slot9c-cert"].(map[string]any)
			delete(cell, "Malformed")
		}, store.ErrCorrupt},
		{"short version tuple", func(s map[string]any) {
			s["profile"].(map[string]any)["PIVVersion"] = []int{1, 0}
		}, store.ErrCorrupt},
		{"long version tuple", func(s map[string]any) {
			s["profile"].(map[string]any)["Firmware"] = []int{3, 4, 9, 1}
		}, store.ErrCorrupt},
		{"invalid image ID", func(s map[string]any) {
			s["imageID"] = "unversioned-id"
		}, store.ErrCorrupt},
		{"control in reader name", func(s map[string]any) {
			s["profile"].(map[string]any)["ReaderName"] = "YubiKey NEO \x1b[0m"
		}, store.ErrCorrupt},
		{"format control in reader name", func(s map[string]any) {
			s["profile"].(map[string]any)["ReaderName"] = "YubiKey NEO \u202e"
		}, store.ErrCorrupt},
		{"catalog-independent", func(s map[string]any) {
			s["profile"].(map[string]any)["ID"] = "unknown-to-catalog@1"
			s["imageID"] = "unknown-image@1"
			s["catalogDigest"] = "informational"
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkSnapshotOpen(t, tc.want, func(data []byte) []byte {
				var document map[string]any
				if err := json.Unmarshal(data, &document); err != nil {
					t.Fatal(err)
				}
				tc.change(document)
				data, err := json.MarshalIndent(document, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				return data
			})
		})
	}
}

func TestSnapshotOpenRejectsDuplicateMembers(t *testing.T) {
	for _, tc := range []struct {
		name, original, replacement string
	}{
		{"state version", `"stateVersion":1`, `"stateVersion":99,"stateVersion":1`},
		{"driver version", `"Driver":"yubikey@1"`, `"Driver":"yubikey@99","Driver":"yubikey@1"`},
		{"case-insensitive driver alias", `"Driver":"yubikey@1"`, `"driver":"yubikey@1","Driver":"yubikey@1"`},
		{"nested cell rule", `"slot9c-cert":{`, `"slot9c-cert":null,"slot9c-cert":{`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkSnapshotOpen(t, store.ErrCorrupt, func(data []byte) []byte {
				if !bytes.Contains(data, []byte(tc.original)) {
					t.Fatal("fixture is missing expected JSON")
				}
				return bytes.Replace(data, []byte(tc.original), []byte(tc.replacement), 1)
			})
		})
	}
}

func checkSnapshotOpen(t *testing.T, want error, edit func([]byte) []byte) {
	t.Helper()
	repo := store.NewMemory()
	d, _ := createCard(t, repo, "neo-public@1")
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	lease, err := repo.Open(t.Context(), "card")
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	revision, data, err := lease.Load()
	if err != nil {
		t.Fatal(err)
	}
	wantRevision, _, err := lease.Commit(revision, edit(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := sim.Open(t.Context(), repo, "card")
	if got != nil {
		defer got.Close()
	}
	if !errors.Is(err, want) || (got == nil) != (want != nil) {
		t.Fatalf("open error: %v, want %v", err, want)
	}
	if got != nil {
		if info := got.Info(); info.ProfileID != "unknown-to-catalog@1" || info.ImageID != "unknown-image@1" {
			t.Fatalf("open changed saved profile: %+v", info)
		}
		selectedCard(t, got)
		if err := got.Close(); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := repo.Open(t.Context(), "card")
	if err != nil {
		t.Fatalf("open did not release lease: %v", err)
	}
	defer reopened.Close()
	if revision, _, err := reopened.Load(); revision != wantRevision || err != nil {
		t.Fatalf("open changed stored revision: %d, %v", revision, err)
	}
}

func TestExpectedProfileMismatchReleasesLease(t *testing.T) {
	repo := store.NewMemory()
	d, _ := createCard(t, repo, "neo-public@1")
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := sim.Open(t.Context(), repo, "card", sim.WithExpectedProfile("fusion-lab@1")); !errors.Is(err, sim.ErrProfileMismatch) {
		t.Fatalf("open with mismatched profile: %v", err)
	}
	d2, err := sim.Open(t.Context(), repo, "card", sim.WithExpectedProfile("neo-lab@1"))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
}
