package sim_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/vendors"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSnapshotPersistsOnlyCardData(t *testing.T) {
	repo := store.NewMemory()
	d, _ := createCard(t, repo, neoModel)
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
	want := []string{"stateVersion", "model", "identity", "initial", "current"}
	if len(fields) != len(want) || string(fields["stateVersion"]) != "3" || string(fields["model"]) != `"yubikey-neo-3.4.9"` {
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
		{"future version", func(s *state.Snapshot) { s.Version = 4 }, store.ErrUnsupportedVersion, "state version"},
		{"unknown model", func(s *state.Snapshot) { s.Model = "private-marker" }, store.ErrUnsupportedVersion, "model ID is unknown"},
		{"incompatible model", func(s *state.Snapshot) { s.Model = fusionModel }, store.ErrCorrupt, "initial state"},
		{"invalid reader identity", func(s *state.Snapshot) { s.Identity.ReaderID = "private-marker" }, store.ErrCorrupt, "identity"},
		{"zero serial", func(s *state.Snapshot) { s.Identity.Serial = 0 }, store.ErrCorrupt, "identity"},
		{"attestation on legacy model", func(s *state.Snapshot) { s.Identity.AttestationAlgorithm = piv.AlgECCP256 }, store.ErrCorrupt, "attestation algorithm"},
		{"invalid current retry limit", func(s *state.Snapshot) { s.Current.PIN.Max = 256 }, store.ErrCorrupt, "current state"},
		{"unexpected vendor state", func(s *state.Snapshot) { s.Current.Vendor = json.RawMessage(`{"extra":1}`) }, store.ErrCorrupt, "current state"},
		{"touch management policy on NEO", func(s *state.Snapshot) { s.Current.ManagementTouchPolicy = piv.TouchPolicyAlways }, store.ErrCorrupt, "current state"},
		{"missing initial cell", func(s *state.Snapshot) { delete(s.Initial.Cells, "slot9c-cert") }, store.ErrCorrupt, "initial state"},
		{"unknown current cell", func(s *state.Snapshot) { s.Current.Cells["unknown-cell"] = s.Current.Cells["slot9c-cert"] }, store.ErrCorrupt, "current state"},
		{"invalid current cell", func(s *state.Snapshot) {
			cell := s.Current.Cells["slot9c-cert"]
			cell.Data = []byte("private-marker")
			s.Current.Cells["slot9c-cert"] = cell
		}, store.ErrCorrupt, "current state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			checkSnapshotOpen(t, tc.want, tc.reason, tc.want == store.ErrUnsupportedVersion, func(data []byte) []byte {
				snapshot, _, _, err := state.Decode(data, vendors.Lookup)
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

func TestSnapshotOpenRejectsLegacyVersions(t *testing.T) {
	for _, tc := range []struct {
		version, header string
	}{
		{"1", `"stateVersion":1,"profile":{"Driver":"yubikey@1"},"catalogDigest":"private-marker"`},
		{"2", `"stateVersion":2,"profileID":"neo-lab@1","imageID":"neo-public@1"`},
	} {
		t.Run(tc.version, func(t *testing.T) {
			checkSnapshotOpen(t, store.ErrUnsupportedVersion, "legacy snapshot format version "+tc.version, false, func(data []byte) []byte {
				return replaceSnapshotBytes(t, data, `"stateVersion":3,"model":"yubikey-neo-3.4.9"`, tc.header)
			})
		})
	}
}

func TestSnapshotOpenRejectsNoncanonicalEncoding(t *testing.T) {
	for _, tc := range []struct {
		name, original, replacement string
	}{
		{"whitespace", `,"model":`, `, "model":`},
		{"member order", `"stateVersion":3,"model":"yubikey-neo-3.4.9"`, `"model":"yubikey-neo-3.4.9","stateVersion":3`},
		{"alternate string escape", `"yubikey-neo-3.4.9"`, `"\u0079ubikey-neo-3.4.9"`},
		{"embedded profile", `"model":"yubikey-neo-3.4.9"`, `"model":"yubikey-neo-3.4.9","profile":{"ReaderName":"private-marker"}`},
		{"catalog digest", `"model":"yubikey-neo-3.4.9"`, `"model":"yubikey-neo-3.4.9","catalogDigest":"private-marker"`},
		{"legacy image ID", `"model":"yubikey-neo-3.4.9"`, `"model":"yubikey-neo-3.4.9","imageID":"neo-public@1"`},
		{"omitted model ID", `,"model":"yubikey-neo-3.4.9"`, ``},
		{"duplicate state version", `"stateVersion":3`, `"stateVersion":99,"stateVersion":3`},
		{"duplicate model ID", `"model":"yubikey-neo-3.4.9"`, `"model":"private-marker","model":"yubikey-neo-3.4.9"`},
		{"case-insensitive model ID alias", `"model":"yubikey-neo-3.4.9"`, `"Model":"private-marker","model":"yubikey-neo-3.4.9"`},
		{"duplicate nested cell", `"slot9c-cert":{`, `"slot9c-cert":null,"slot9c-cert":{`},
		{"null cell", `"slot9a-cert":{"Present":false,"Data":null}`, `"slot9a-cert":null`},
		{"omitted nested cell field", `,"Data":null`, ``},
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
	d, _ := createCard(t, repo, neoModel)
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

func TestExpectedModelMismatchReleasesLease(t *testing.T) {
	repo := store.NewMemory()
	d, _ := createCard(t, repo, neoModel)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := sim.Open(t.Context(), repo, "card", sim.WithExpectedModel(fusionModel)); !errors.Is(err, sim.ErrModelMismatch) {
		t.Fatalf("open with mismatched model: %v", err)
	}
	d2, err := sim.Open(t.Context(), repo, "card", sim.WithExpectedModel(neoModel))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
}
