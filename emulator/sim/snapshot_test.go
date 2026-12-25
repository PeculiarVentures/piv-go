package sim_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/store"
)

func TestSnapshotPersistsOnlyCardData(t *testing.T) {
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
	_, data, err := lease.Load()
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		t.Fatal("saved snapshot is not a JSON object")
	}
	want := []string{"stateVersion", "profileID", "imageID", "identity", "initial", "current"}
	if len(fields) != len(want) || string(fields["stateVersion"]) != "2" {
		t.Fatal("saved snapshot has an unexpected format")
	}
	for _, key := range want {
		if _, ok := fields[key]; !ok {
			t.Errorf("saved snapshot is missing %s", key)
		}
	}
}

func TestSnapshotOpenChecksVersionsAndStoredInvariants(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*state.Snapshot)
		want   error
		reason string
	}{
		{"future version", func(s *state.Snapshot) { s.Version = 3 }, store.ErrUnsupportedVersion, "state version"},
		{"unknown profile", func(s *state.Snapshot) { s.ProfileID = "private-marker@1" }, store.ErrUnsupportedVersion, "profile ID is unknown"},
		{"incompatible profile", func(s *state.Snapshot) { s.ProfileID = "fusion-lab@1" }, store.ErrCorrupt, "initial state"},
		{"invalid image ID", func(s *state.Snapshot) { s.ImageID = "private-marker" }, store.ErrCorrupt, "image ID"},
		{"invalid reader identity", func(s *state.Snapshot) { s.Identity.ReaderID = "private-marker" }, store.ErrCorrupt, "identity"},
		{"zero serial", func(s *state.Snapshot) { s.Identity.Serial = 0 }, store.ErrCorrupt, "identity"},
		{"incompatible retry limits", func(s *state.Snapshot) { s.Current.PIN.Max++ }, store.ErrCorrupt, "retry limits"},
		{"missing initial cell", func(s *state.Snapshot) { delete(s.Initial.Cells, "slot9c-cert") }, store.ErrCorrupt, "initial state"},
		{"invalid current cell", func(s *state.Snapshot) {
			cell := s.Current.Cells["slot9c-cert"]
			cell.Data = []byte("private-marker")
			s.Current.Cells["slot9c-cert"] = cell
		}, store.ErrCorrupt, "current state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkSnapshotOpen(t, tc.want, tc.reason, tc.want == store.ErrUnsupportedVersion, func(data []byte) []byte {
				snapshot, _, err := state.Decode(data)
				if err != nil {
					t.Fatal(err)
				}
				tc.change(&snapshot)
				data, err = snapshot.Encode()
				if err != nil {
					t.Fatal(err)
				}
				return data
			})
		})
	}
}

func TestSnapshotOpenRejectsLegacyVersion(t *testing.T) {
	checkSnapshotOpen(t, store.ErrUnsupportedVersion, "legacy snapshot format version 1", false, func(data []byte) []byte {
		return replaceSnapshotBytes(t, data,
			`"stateVersion":2,"profileID":"neo-lab@1"`,
			`"stateVersion":1,"profile":{"Driver":"yubikey@1"},"catalogDigest":"private-marker"`)
	})
}

func TestSnapshotOpenRejectsNoncanonicalEncoding(t *testing.T) {
	for _, tc := range []struct {
		name, original, replacement string
	}{
		{"whitespace", `,"profileID":`, `, "profileID":`},
		{"member order", `"stateVersion":2,"profileID":"neo-lab@1"`, `"profileID":"neo-lab@1","stateVersion":2`},
		{"alternate string escape", `"neo-lab@1"`, `"\u006eeo-lab@1"`},
		{"embedded profile", `"profileID":"neo-lab@1"`, `"profileID":"neo-lab@1","profile":{"ReaderName":"private-marker"}`},
		{"catalog digest", `"profileID":"neo-lab@1"`, `"profileID":"neo-lab@1","catalogDigest":"private-marker"`},
		{"omitted profile ID", `,"profileID":"neo-lab@1"`, ``},
		{"duplicate state version", `"stateVersion":2`, `"stateVersion":99,"stateVersion":2`},
		{"duplicate profile ID", `"profileID":"neo-lab@1"`, `"profileID":"private-marker@1","profileID":"neo-lab@1"`},
		{"case-insensitive profile ID alias", `"profileID":"neo-lab@1"`, `"profileid":"private-marker@1","profileID":"neo-lab@1"`},
		{"duplicate nested cell", `"slot9c-cert":{`, `"slot9c-cert":null,"slot9c-cert":{`},
		{"null cell", `"slot9a-cert":{"Present":false,"Data":null,"Malformed":false}`, `"slot9a-cert":null`},
		{"omitted nested cell field", `,"Malformed":false`, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkSnapshotOpen(t, store.ErrCorrupt, "snapshot encoding", false, func(data []byte) []byte {
				return replaceSnapshotBytes(t, data, tc.original, tc.replacement)
			})
		})
	}
}

func TestSnapshotOpenRejectsMalformedJSON(t *testing.T) {
	checkSnapshotOpen(t, store.ErrCorrupt, "snapshot header", false, func(data []byte) []byte {
		return data[:len(data)-1]
	})
}

func replaceSnapshotBytes(t *testing.T, data []byte, original, replacement string) []byte {
	t.Helper()
	if !bytes.Contains(data, []byte(original)) {
		t.Fatal("fixture is missing expected JSON")
	}
	return bytes.Replace(data, []byte(original), []byte(replacement), 1)
}

func checkSnapshotOpen(t *testing.T, want error, reason string, wantCompatibleBuild bool, edit func([]byte) []byte) {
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
	edited := edit(data)
	wantRevision, _, err := lease.Commit(revision, edited)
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
	if !errors.Is(err, want) || got != nil {
		t.Fatalf("open error: %v, want %v", err, want)
	}
	if message := err.Error(); !strings.Contains(message, reason) || !strings.Contains(message, "piv sim create") ||
		strings.Contains(message, "compatible or newer piv build") != wantCompatibleBuild {
		t.Fatal("open error omitted the reason or recreation guidance")
	}
	if strings.Contains(err.Error(), "private-marker") {
		t.Fatal("open error exposed snapshot contents")
	}
	reopened, err := repo.Open(t.Context(), "card")
	if err != nil {
		t.Fatalf("open did not release lease: %v", err)
	}
	defer reopened.Close()
	if revision, saved, err := reopened.Load(); revision != wantRevision || !bytes.Equal(saved, edited) || err != nil {
		t.Fatalf("open changed stored revision or contents: revision %d, error %v", revision, err)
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
