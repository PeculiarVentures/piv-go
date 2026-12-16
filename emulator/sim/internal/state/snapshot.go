// Package state handles the simulator's versioned, self-contained snapshot.
package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/store"
)

const Version = 1

type Identity struct {
	ReaderID string `json:"readerID"`
	Serial   uint32 `json:"serial"`
}

type Snapshot struct {
	Version       int             `json:"stateVersion"`
	Profile       profile.Profile `json:"profile"`
	ImageID       string          `json:"imageID"`
	CatalogDigest string          `json:"catalogDigest"`
	Identity      Identity        `json:"identity"`
	Initial       profile.State   `json:"initial"`
	Current       profile.State   `json:"current"`
}

func (s Snapshot) Encode() ([]byte, error) {
	data, err := json.Marshal(s)
	if err != nil || len(data) > store.MaxStateBytes {
		return nil, fmt.Errorf("%w: cannot encode simulator snapshot", store.ErrCorrupt)
	}
	return data, nil
}

func Decode(data []byte) (Snapshot, error) {
	var s Snapshot
	if len(data) > store.MaxStateBytes || !utf8.Valid(data) {
		return s, invalid("snapshot schema")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := decodeValue(decoder, 0)
	if err != nil {
		return s, invalid("snapshot schema")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return s, invalid("snapshot schema")
	}
	header, _ := value.(map[string]any)
	number, ok := header["stateVersion"].(json.Number)
	if !ok {
		return s, invalid("stateVersion")
	}
	version, err := number.Int64()
	if err != nil {
		return s, invalid("stateVersion")
	}
	if version != Version {
		return s, fmt.Errorf("%w: simulator state version", store.ErrUnsupportedVersion)
	}
	definition, _ := header["profile"].(map[string]any)
	driver, _ := definition["Driver"].(string)
	if driver == "" {
		return s, invalid("driver")
	}
	if !profile.SupportedDriver(driver) {
		return s, fmt.Errorf("%w: simulator driver", store.ErrUnsupportedVersion)
	}
	if json.Unmarshal(data, &s) != nil || !matchesEncoding(value, s) {
		return Snapshot{}, invalid("snapshot schema")
	}
	if s.Identity.Serial == 0 || !hexString(s.Identity.ReaderID, 16) ||
		!profile.ValidVersionedID(s.ImageID) ||
		strings.ContainsFunc(s.Profile.ReaderName, func(r rune) bool { return !unicode.IsPrint(r) || r == utf8.RuneError }) {
		return Snapshot{}, invalid("identity")
	}
	if err := profile.ValidateInitial(s.Profile, s.Initial); err != nil {
		return Snapshot{}, invalid("initial profile or state")
	}
	if err := profile.Validate(s.Profile, s.Current); err != nil {
		return Snapshot{}, invalid("current profile or state")
	}
	if s.Initial.PIN.Max != s.Current.PIN.Max || s.Initial.PUK.Max != s.Current.PUK.Max || s.Initial.MGM.Max != s.Current.MGM.Max {
		return Snapshot{}, invalid("retry limits")
	}
	return s, nil
}

// decodeValue preserves exact JSON members and rejects duplicate keys before
// they can be collapsed by decoding into a struct or map.
func decodeValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, invalid("snapshot nesting")
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		fields := make(map[string]any)
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			name, ok := key.(string)
			if _, exists := fields[name]; !ok || exists {
				return nil, invalid("object field")
			}
			fields[name], err = decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
		}
		_, err := decoder.Token()
		return fields, err
	case json.Delim('['):
		items := make([]any, 0)
		for decoder.More() {
			item, err := decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		_, err := decoder.Token()
		return items, err
	default:
		return token, nil
	}
}

// matchesEncoding catches elements that the typed decoder silently discards
// or defaults, such as a null cell, an omitted field, or an oversized tuple.
// Comparing JSON values allows different whitespace and member order.
func matchesEncoding(input any, s Snapshot) bool {
	data, err := json.Marshal(s)
	if err != nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var expected any
	return decoder.Decode(&expected) == nil && reflect.DeepEqual(input, expected)
}

func hexString(s string, size int) bool {
	if len(s) != 2*size {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func invalid(field string) error {
	return fmt.Errorf("%w: invalid simulator %s", store.ErrCorrupt, field)
}
