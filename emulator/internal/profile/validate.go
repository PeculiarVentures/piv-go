package profile

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var modelID = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

func ValidModelID(id string) bool { return modelID.MatchString(id) }

// NewState allocates the common card cells before the driver initializes its state.
func NewState(p Profile) State {
	state := State{Cells: make(map[string]Cell), Slots: make(map[byte]Slot)}
	for id, rule := range p.Cells {
		state.SetCell(id, rule, Cell{})
	}
	return state
}

func PrimarySlots() []byte {
	return []byte{byte(piv.SlotAuthentication), byte(piv.SlotSignature), byte(piv.SlotKeyManagement), byte(piv.SlotCardAuth)}
}

// CertificateCell wraps DER in the uncompressed PIV certificate object format.
func CertificateCell(der []byte) Cell {
	payload := iso7816.EncodeTLV(0x70, der)
	payload = append(payload, 0x71, 0x01, 0x00, 0xfe, 0x00)
	return Cell{Present: true, Data: iso7816.EncodeTLV(0x53, payload)}
}

// Validate checks saved state against the built-in model.
func Validate(p Profile, s State) error {
	if err := validateCells(p, s); err != nil {
		return err
	}
	for _, field := range []struct {
		name   string
		limits RetryLimits
		value  Retry
	}{
		{"PIN", p.PIN, s.PIN},
		{"PUK", p.PUK, s.PUK},
		{"MGM", p.MGM, s.MGM},
	} {
		if !validRetry(field.name, field.limits, field.value, len(p.FactoryManagementKey)) {
			return fmt.Errorf("state.%s is invalid", field.name)
		}
	}
	return nil
}

func validRetry(name string, limits RetryLimits, retry Retry, managementKeySize int) bool {
	if limits.Max == 0 {
		return retry.Value == nil && retry.Max == 0 && retry.Left == 0 && !retry.Blocked
	}
	if retry.Max < limits.Min || retry.Max > limits.Max || retry.Left < 0 || retry.Left > retry.Max || retry.Blocked != (retry.Left == 0) {
		return false
	}
	if name == "MGM" {
		return len(retry.Value) == managementKeySize
	}
	return limits.ValidReference(retry.Value)
}

func ValidReference(value []byte) bool {
	return len(value) >= 1 && len(value) <= 8 && !bytes.Contains(value, []byte{0xff})
}

func (l RetryLimits) ValidReference(value []byte) bool {
	if !ValidReference(value) || (l.ReferenceFormat != "" && len(value) < 6) {
		return false
	}
	if l.ReferenceFormat == ReferenceASCII6To8 {
		for _, b := range value {
			if b > 0x7f {
				return false
			}
		}
	}
	return true
}

func validateCells(p Profile, s State) error {
	known := 0
	total := 0
	for id, rule := range p.Cells {
		cell, ok := s.Cells[id]
		if !ok {
			if rule.Sparse {
				continue
			}
			return errors.New("state.Cells is missing a defined cell")
		}
		if rule.Sparse && !cell.Present {
			return fmt.Errorf("state.Cells[%s]: absent sparse cell must be omitted", id)
		}
		if err := ValidateCell(rule, cell); err != nil {
			return fmt.Errorf("state.Cells[%s]: %w", id, err)
		}
		known++
		total += len(cell.Data)
		if total > MaxSnapshotBytes/2 {
			return errors.New("state.Cells exceeds snapshot size limit")
		}
	}
	if known != len(s.Cells) {
		return errors.New("state cells do not match model")
	}
	return nil
}

// ValidateCell checks that a seeded or saved cell fits the model.
func ValidateCell(rule CellRule, cell Cell) error {
	if !cell.Present && cell.Data != nil {
		return errors.New("absent cell has content")
	}
	if len(cell.Data) > rule.MaxSize {
		return errors.New("cell exceeds its size limit")
	}
	if cell.Present && rule.Format == PIV53 && !ValidPIV53(cell.Data) {
		return errors.New("cell must contain one complete 53 TLV")
	}
	return nil
}

// ValidPIV53 recognizes a single complete, canonical BER-TLV data object.
// The enclosed content is supplied by the binding and can be opaque.
func ValidPIV53(data []byte) bool {
	_, ok := FixedTLV(data, 0x53)
	return ok
}

// FixedTLV accepts a single TLV with the given one-byte tag and canonical
// definite lengths up to 65535. The returned value borrows the input bytes.
func FixedTLV(data []byte, tag byte) ([]byte, bool) {
	value, rest, ok := FixedTLVPrefix(data, tag)
	if !ok || len(rest) != 0 {
		return nil, false
	}
	return value, true
}

// FixedTLVPrefix accepts the same encodings as FixedTLV but also returns
// any bytes following the TLV. Both slices borrow the input bytes.
func FixedTLVPrefix(data []byte, tag byte) (value, rest []byte, ok bool) {
	if len(data) < 2 || data[0] != tag {
		return nil, nil, false
	}
	offset, length := 2, int(data[1])
	switch {
	case length < 0x80:
	case length == 0x81 && len(data) >= 3 && data[2] >= 0x80:
		offset, length = 3, int(data[2])
	case length == 0x82 && len(data) >= 4 && data[2] != 0:
		offset, length = 4, int(binary.BigEndian.Uint16(data[2:4]))
	default:
		return nil, nil, false
	}
	if len(data)-offset < length {
		return nil, nil, false
	}
	end := offset + length
	return data[offset:end], data[end:], true
}

// ValidateDefinition validates the common portions of a built-in model.
func ValidateDefinition(p Profile) error {
	if !ValidModelID(p.ID) ||
		p.ReaderName == "" || len(p.ReaderName) > 128 || len(p.ATR) < 2 || len(p.ATR) > 33 ||
		p.MaxCommand < 1 || p.MaxCommand > 65535 || p.MaxResponse < 1 || p.MaxResponse > 256 ||
		p.MaxContinuationResponse < 0 || p.MaxContinuationResponse > 256 ||
		!validSource(p.Source) || !ValidFailureSW(p.SelectMissingSW) {
		return errors.New("model identity or limits are invalid")
	}
	switch p.Le {
	case "ignore", "chunk61", "strict6C":
	default:
		return errors.New("model.Le is invalid")
	}
	for _, limits := range []RetryLimits{p.PIN, p.PUK, p.MGM} {
		if limits != (RetryLimits{}) && (limits.Min < 1 || limits.Max > 255 ||
			limits.Default < limits.Min || limits.Default > limits.Max ||
			!ValidFailureSW(limits.BlockedSW) || !validSource(limits.Source)) {
			return errors.New("model retry limits are invalid")
		}
	}
	if p.PIN.Max == 0 {
		return errors.New("model does not define PIN retries")
	}
	for _, format := range []string{p.PIN.ReferenceFormat, p.PUK.ReferenceFormat} {
		switch format {
		case "", ReferenceBytes6To8, ReferenceASCII6To8:
		default:
			return errors.New("model reference format is invalid")
		}
	}
	if p.MGM.BlockOnLastFailure || p.MGM.ReferenceFormat != "" {
		return errors.New("model MGM cannot define a PIN or PUK policy")
	}
	keySize := len(p.FactoryManagementKey)
	switch {
	case p.ManagementAlgorithm != 0:
		if p.MGM.Max != 0 || keySize == 0 || keySize != ManagementKeySize(p.ManagementAlgorithm) {
			return errors.New("model management key is invalid")
		}
	case p.MGM.Max != 0:
		if keySize == 0 {
			return errors.New("model management key is missing")
		}
	case keySize != 0:
		return errors.New("model does not support management credentials")
	}

	aids, err := validateApplets(p)
	if err != nil {
		return err
	}
	return validateBindings(p, aids)
}

func validateApplets(p Profile) (map[string]string, error) {
	names := make(map[string]bool)
	aids := make(map[string]string)
	var initial, empty [4]bool
	for _, app := range p.Applets {
		aid := hexBytes(app.AID)
		if names[app.Name] || app.Channel > 3 || !validSource(app.Source) ||
			len(app.AID) > 16 || (len(app.AID) == 0 && !app.AcceptEmpty) ||
			(app.PartialLength != 0 && (app.PartialLength < 5 || app.PartialLength >= len(app.AID))) ||
			len(app.FCI) > p.MaxResponse {
			return nil, errors.New("model.Applets contains an invalid applet")
		}
		if (app.Initial && initial[app.Channel]) || (app.AcceptEmpty && empty[app.Channel]) {
			return nil, errors.New("model.Applets contains ambiguous selection rules")
		}
		if app.Name == "" || (app.Name == PIV && (app.Channel != 0 || len(app.AID) == 0)) {
			return nil, errors.New("model.Applets contains an invalid name or PIV route")
		}
		if _, exists := aids[aid]; exists {
			return nil, errors.New("model.Applets contains duplicate AIDs")
		}
		names[app.Name], aids[aid] = true, app.Name
		initial[app.Channel] = initial[app.Channel] || app.Initial
		empty[app.Channel] = empty[app.Channel] || app.AcceptEmpty
	}
	if !names[PIV] {
		return nil, errors.New("model.Applets is missing the PIV applet")
	}
	return aids, nil
}

func validateBindings(p Profile, aids map[string]string) error {
	addresses := make(map[Address]bool)
	bound := make(map[string]bool)
	managementSupported := p.MGM.Max != 0 || p.ManagementAlgorithm != 0
	for _, b := range p.Bindings {
		a := b.Address
		if addresses[a] || aids[a.AID] == "" || a.Namespace == "" || !validHex(a.Selector, 1, 4) || !validSource(b.Source) {
			return errors.New("model.Bindings has an invalid or duplicate address")
		}
		addresses[a] = true
		if b.Kind == Computed {
			if b.Cell != "" || b.WriteMGM || b.ClearEmpty || b.AbsentSW != 0 || b.Property == "" {
				return errors.New("model.Bindings has an invalid computed binding")
			}
			continue
		}
		cell, exists := p.Cells[b.Cell]
		if !exists || b.Kind != cell.Format ||
			!ValidFailureSW(b.AbsentSW) || b.Property != "" ||
			(b.WriteMGM && (b.Kind != PIV53 || !managementSupported)) || (b.ClearEmpty && !b.WriteMGM) {
			return errors.New("model.Bindings is incompatible with its cell or applet")
		}
		bound[b.Cell] = true
	}
	for id, cell := range p.Cells {
		if !bound[id] || !validCellID(id) || cell.MaxSize < 1 || cell.MaxSize > 65535 ||
			(cell.Format != PIV53 && (cell.Format != Raw || cell.WrapDER)) {
			return errors.New("model.Cells contains an invalid or unbound cell")
		}
	}
	for i, rule := range p.Absence {
		if aids[rule.AID] == "" || rule.Namespace == "" || !validHex(rule.Prefix, 1, rule.SelectorLen) ||
			rule.SelectorLen < 1 || rule.SelectorLen > 4 || !ValidFailureSW(rule.SW) || !validSource(rule.Source) {
			return errors.New("model.Absence contains an invalid rule")
		}
		for _, earlier := range p.Absence[:i] {
			if earlier.AID == rule.AID && earlier.Namespace == rule.Namespace && earlier.SelectorLen == rule.SelectorLen &&
				(strings.HasPrefix(earlier.Prefix, rule.Prefix) || strings.HasPrefix(rule.Prefix, earlier.Prefix)) {
				return errors.New("model.Absence contains overlapping rules")
			}
		}
	}
	return nil
}

func validHex(value string, minLen, maxLen int) bool {
	b, err := hex.DecodeString(value)
	return err == nil && minLen <= len(b) && len(b) <= maxLen && value == hexBytes(b)
}

func validCellID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func ValidFailureSW(sw uint16) bool {
	return sw >= 0x6200 && sw < 0x7000
}

func validSource(s Source) bool {
	if s.Ref == "" || len(s.Ref) > 512 {
		return false
	}
	switch s.Kind {
	case "hardware", "report", "derived", "assumed", "synthetic":
		return true
	default:
		return false
	}
}
