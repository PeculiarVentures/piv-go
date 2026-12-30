// Package state handles the simulator's versioned snapshot format.
package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/simdiag"
)

const Version = 3

// ErrSnapshotTooLarge identifies a snapshot that exceeds the repository size limit.
var ErrSnapshotTooLarge = fmt.Errorf("%w: encoded simulator snapshot exceeds the size limit", store.ErrCorrupt)

type Identity struct {
	ReaderID             string `json:"readerID"`
	Serial               uint32 `json:"serial"`
	AttestationAlgorithm byte   `json:"attestationAlgorithm,omitempty"`
}

type Snapshot struct {
	Version  int           `json:"stateVersion"`
	Model    string        `json:"model"`
	Identity Identity      `json:"identity"`
	Initial  profile.State `json:"initial"`
	Current  profile.State `json:"current"`
}

// A driver can fill newly introduced state in an older snapshot of its model.
type snapshotUpgrader interface {
	UpgradeSnapshot(profile.Profile, *profile.State, *profile.State)
}

// A model can change retry limits independently of the saved initial
// specification through factory reset or vendor retry configuration.
type retryLimitsResetter interface {
	RetryLimitsReset(profile.Profile, profile.State, profile.State) bool
}

func (s Snapshot) Encode() ([]byte, error) {
	data, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode simulator snapshot", store.ErrCorrupt)
	}
	if len(data) > store.MaxStateBytes {
		return nil, ErrSnapshotTooLarge
	}
	return data, nil
}

// Decode validates the persisted state against the current built-in model.
func Decode(data []byte, lookup func(string) (profile.Profile, driver.Driver, bool)) (Snapshot, profile.Profile, driver.Driver, error) {
	if len(data) > store.MaxStateBytes || !utf8.Valid(data) {
		return Snapshot{}, profile.Profile{}, nil, invalid("snapshot encoding")
	}

	// Read the version without interpreting the state of other formats.
	var header struct {
		Version *int `json:"stateVersion"`
	}
	if json.Unmarshal(data, &header) != nil || header.Version == nil {
		return Snapshot{}, profile.Profile{}, nil, invalid("snapshot header")
	}
	switch *header.Version {
	case 1, 2:
		message := fmt.Sprintf("virtual card uses legacy snapshot format version %d", *header.Version)
		return Snapshot{}, profile.Profile{}, nil, simdiag.NewSnapshotError(message, store.ErrUnsupportedVersion, true)
	case Version:
	default:
		return Snapshot{}, profile.Profile{}, nil, simdiag.NewSnapshotError("virtual card snapshot uses an unsupported state version", store.ErrUnsupportedVersion, false)
	}

	var s Snapshot
	if json.Unmarshal(data, &s) != nil {
		return Snapshot{}, profile.Profile{}, nil, invalid("snapshot schema")
	}
	// A typed decode can silently discard, normalize, or default fields.
	canonical, err := s.Encode()
	if err != nil || !bytes.Equal(data, canonical) {
		return Snapshot{}, profile.Profile{}, nil, invalid("snapshot encoding")
	}
	if s.Identity.Serial == 0 || !hexString(s.Identity.ReaderID, 16) {
		return Snapshot{}, profile.Profile{}, nil, invalid("identity")
	}
	if !profile.ValidModelID(s.Model) {
		return Snapshot{}, profile.Profile{}, nil, invalid("model ID")
	}
	p, impl, ok := lookup(s.Model)
	if !ok {
		return Snapshot{}, profile.Profile{}, nil, simdiag.NewSnapshotError("virtual card snapshot model ID is unknown to this build", store.ErrUnsupportedVersion, false)
	}
	if s.Identity.AttestationAlgorithm != 0 && !slices.Contains(p.AttestationAlgorithms, s.Identity.AttestationAlgorithm) {
		return Snapshot{}, profile.Profile{}, nil, invalid("attestation algorithm")
	}
	if upgrader, ok := impl.(snapshotUpgrader); ok {
		upgrader.UpgradeSnapshot(p, &s.Initial, &s.Current)
	}
	if err := driver.Validate(p, impl, s.Initial); err != nil {
		return Snapshot{}, profile.Profile{}, nil, simdiag.NewSnapshotError("virtual card snapshot initial state is incompatible with its model", store.ErrCorrupt, false)
	}
	if err := driver.Validate(p, impl, s.Current); err != nil {
		return Snapshot{}, profile.Profile{}, nil, simdiag.NewSnapshotError("virtual card snapshot current state is incompatible with its model", store.ErrCorrupt, false)
	}
	if s.Initial.PIN.Max != s.Current.PIN.Max || s.Initial.PUK.Max != s.Current.PUK.Max || s.Initial.MGM.Max != s.Current.MGM.Max {
		resetter, ok := impl.(retryLimitsResetter)
		if !ok || !resetter.RetryLimitsReset(p, s.Initial, s.Current) {
			return Snapshot{}, profile.Profile{}, nil, invalid("retry limits")
		}
	}
	return s, p, impl, nil
}

func hexString(s string, size int) bool {
	if len(s) != 2*size {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func invalid(field string) error {
	return simdiag.NewSnapshotError("invalid virtual card "+field, store.ErrCorrupt, false)
}
