// Package state handles the simulator's versioned snapshot format.
package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/store"
)

const Version = 2

type Identity struct {
	ReaderID string `json:"readerID"`
	Serial   uint32 `json:"serial"`
}

type Snapshot struct {
	Version   int           `json:"stateVersion"`
	ProfileID string        `json:"profileID"`
	ImageID   string        `json:"imageID"`
	Identity  Identity      `json:"identity"`
	Initial   profile.State `json:"initial"`
	Current   profile.State `json:"current"`
}

func (s Snapshot) Encode() ([]byte, error) {
	data, err := json.Marshal(s)
	if err != nil || len(data) > store.MaxStateBytes {
		return nil, fmt.Errorf("%w: cannot encode simulator snapshot", store.ErrCorrupt)
	}
	return data, nil
}

// Decode validates the persisted state against the current built-in profile.
func Decode(data []byte) (Snapshot, profile.Profile, error) {
	if len(data) > store.MaxStateBytes || !utf8.Valid(data) {
		return Snapshot{}, profile.Profile{}, invalid("snapshot encoding")
	}

	// Read the version without interpreting the state of other formats.
	var header struct {
		Version *int `json:"stateVersion"`
	}
	if json.Unmarshal(data, &header) != nil || header.Version == nil {
		return Snapshot{}, profile.Profile{}, invalid("snapshot header")
	}
	switch *header.Version {
	case 1:
		return Snapshot{}, profile.Profile{}, decodeError{"virtual card uses legacy snapshot format version 1", store.ErrUnsupportedVersion, true}
	case Version:
	default:
		return Snapshot{}, profile.Profile{}, decodeError{"virtual card snapshot uses an unsupported state version", store.ErrUnsupportedVersion, false}
	}

	var s Snapshot
	if json.Unmarshal(data, &s) != nil {
		return Snapshot{}, profile.Profile{}, invalid("snapshot schema")
	}
	// A typed decode can silently discard, normalize, or default fields.
	canonical, err := s.Encode()
	if err != nil || !bytes.Equal(data, canonical) {
		return Snapshot{}, profile.Profile{}, invalid("snapshot encoding")
	}
	if s.Identity.Serial == 0 || !hexString(s.Identity.ReaderID, 16) {
		return Snapshot{}, profile.Profile{}, invalid("identity")
	}
	if !profile.ValidVersionedID(s.ImageID) {
		return Snapshot{}, profile.Profile{}, invalid("image ID")
	}
	if !profile.ValidVersionedID(s.ProfileID) {
		return Snapshot{}, profile.Profile{}, invalid("profile ID")
	}
	p, ok := profile.Lookup(s.ProfileID)
	if !ok {
		return Snapshot{}, profile.Profile{}, decodeError{"virtual card snapshot profile ID is unknown to this build", store.ErrUnsupportedVersion, false}
	}
	if err := profile.ValidateInitial(p, s.Initial); err != nil {
		return Snapshot{}, profile.Profile{}, decodeError{"virtual card snapshot initial state is incompatible with its profile", store.ErrCorrupt, false}
	}
	if err := profile.Validate(p, s.Current); err != nil {
		return Snapshot{}, profile.Profile{}, decodeError{"virtual card snapshot current state is incompatible with its profile", store.ErrCorrupt, false}
	}
	if s.Initial.PIN.Max != s.Current.PIN.Max || s.Initial.PUK.Max != s.Current.PUK.Max || s.Initial.MGM.Max != s.Current.MGM.Max {
		return Snapshot{}, profile.Profile{}, invalid("retry limits")
	}
	return s, p, nil
}

func hexString(s string, size int) bool {
	if len(s) != 2*size {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func invalid(field string) error {
	return decodeError{"invalid virtual card " + field, store.ErrCorrupt, false}
}

type decodeError struct {
	message string
	kind    error
	legacy  bool
}

func (e decodeError) Error() string { return e.message }
func (e decodeError) Unwrap() error { return e.kind }

// Diagnostic returns the fixed message and legacy flag from a decoder error.
func Diagnostic(err error) (message string, legacy bool) {
	var decoded decodeError
	if errors.As(err, &decoded) {
		return decoded.message, decoded.legacy
	}
	return "", false
}
