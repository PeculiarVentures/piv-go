//go:build (linux && !android) || (darwin && !ios)

package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
)

const (
	recordVersion  = 1
	maxRecordBytes = ((MaxStateBytes + 2) / 3 * 4) + 1024
)

type record struct {
	Version  uint64 `json:"version"`
	ID       string `json:"id"`
	Revision uint64 `json:"revision"`
	State    []byte `json:"state"`
	Checksum string `json:"checksum"`
}

func newRecord(id string, revision uint64, state []byte) *record {
	r := &record{Version: recordVersion, ID: id, Revision: revision, State: state}
	if state == nil {
		r.State = []byte{}
	}
	r.Checksum = r.checksum()
	return r
}

func (r *record) checksum() string {
	hash := sha256.New()
	var word [8]byte
	put := func(n uint64) {
		binary.BigEndian.PutUint64(word[:], n)
		hash.Write(word[:])
	}
	put(r.Version)
	put(uint64(len(r.ID)))
	hash.Write([]byte(r.ID))
	put(r.Revision)
	put(uint64(len(r.State)))
	hash.Write(r.State)
	return hex.EncodeToString(hash.Sum(nil))
}

func decodeRecord(file io.Reader, id string) (*record, error) {
	encoded, err := io.ReadAll(io.LimitReader(file, maxRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(encoded) > maxRecordBytes {
		return nil, ErrCorrupt
	}

	// Decode the top-level fields individually so duplicate fields cannot
	// override a value under the checksum.
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	open, err := decoder.Token()
	if err != nil || open != json.Delim('{') {
		return nil, ErrCorrupt
	}
	fields := make(map[string]json.RawMessage, 5)
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || fields[name] != nil {
			return nil, ErrCorrupt
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, ErrCorrupt
		}
		fields[name] = value
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return nil, ErrCorrupt
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrCorrupt
	}

	var version *uint64
	if err := json.Unmarshal(fields["version"], &version); err != nil || version == nil {
		return nil, ErrCorrupt
	}
	if *version != recordVersion {
		return nil, ErrUnsupportedVersion
	}
	result := record{Version: *version}
	var state string
	if len(fields) != 5 || len(fields["state"]) == 0 || fields["state"][0] != '"' ||
		json.Unmarshal(fields["id"], &result.ID) != nil || result.ID != id ||
		json.Unmarshal(fields["revision"], &result.Revision) != nil || result.Revision == 0 ||
		json.Unmarshal(fields["state"], &state) != nil ||
		json.Unmarshal(fields["checksum"], &result.Checksum) != nil {
		return nil, ErrCorrupt
	}
	result.State, err = base64.StdEncoding.Strict().DecodeString(state)
	if err != nil || len(result.State) > MaxStateBytes || result.Checksum != result.checksum() {
		return nil, ErrCorrupt
	}
	return &result, nil
}
