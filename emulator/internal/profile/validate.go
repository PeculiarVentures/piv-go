package profile

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var modelID = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

func ValidModelID(id string) bool { return modelID.MatchString(id) }

// NewState initializes the cells and slots defined by the model.
func (p Profile) NewState() State {
	slots := p.userSlots()
	s := State{Cells: make(map[string]Cell, len(p.Cells)), Slots: make(map[byte]Slot, len(slots))}
	for id := range p.Cells {
		s.Cells[id] = Cell{}
	}
	if p.Driver == FusionDriver {
		s.Cells["label"] = Cell{Present: true, Data: fusionLabel()}
	}
	keyState := "unknown"
	if len(p.YubiKeyAlgorithms) != 0 {
		keyState = Absent
	}
	for _, slot := range slots {
		s.Slots[slot] = Slot{PrivateKey: keyState}
	}
	return s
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
	size := ManagementKeySize(s.ManagementAlgorithm)
	if len(p.YubiKeyAlgorithms) != 0 {
		if size == 0 || len(s.ManagementKey) != size ||
			p.UsesLegacyYubiKeyCrypto() && s.ManagementAlgorithm != piv.Alg3DES {
			return errors.New("state management key is invalid")
		}
	} else if s.ManagementAlgorithm != 0 || s.ManagementKey != nil {
		return errors.New("state has unsupported native management credentials")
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
		if !validRetry(field.name, field.limits, field.value) {
			return fmt.Errorf("state.%s is invalid", field.name)
		}
	}
	return nil
}

func validRetry(name string, limits RetryLimits, retry Retry) bool {
	if limits.Max == 0 {
		return retry.Value == nil && retry.Max == 0 && retry.Left == 0 && !retry.Blocked
	}
	if retry.Max < limits.Min || retry.Max > limits.Max || retry.Left < 0 || retry.Left > retry.Max || retry.Blocked != (retry.Left == 0) {
		return false
	}
	if name == "MGM" {
		return len(retry.Value) == 16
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
	if l.ReferenceFormat == referenceASCII6To8 {
		for _, b := range value {
			if b > 0x7f {
				return false
			}
		}
	}
	return true
}

func validateCells(p Profile, s State) error {
	slots := p.userSlots()
	if len(s.Cells) != len(p.Cells) || len(s.Slots) != len(slots) {
		return errors.New("state cells or slots do not match model")
	}
	total := 0
	for id, rule := range p.Cells {
		cell, ok := s.Cells[id]
		if !ok {
			return errors.New("state.Cells is missing a defined cell")
		}
		if err := ValidateCell(rule, cell); err != nil {
			return fmt.Errorf("state.Cells[%s]: %w", id, err)
		}
		total += len(cell.Data)
		if total > MaxSnapshotBytes/2 {
			return errors.New("state.Cells exceeds snapshot size limit")
		}
	}
	for _, slot := range slots {
		if !validSlot(p, s.Slots[slot]) {
			return errors.New("state.Slots has invalid private key state")
		}
	}
	for tag, object := range s.FusionGeneration {
		if !p.FusionLifecycle || !FusionResettableGenerationTag(tag) {
			return errors.New("state.FusionGeneration has an invalid object")
		}
		if object.Incomplete {
			if !p.FusionCrypto || tag != FusionGenerationTag(byte(piv.SlotAuthentication)) || object.Algorithm != piv.AlgECCP384 ||
				object.PrivatePresent || object.PublicPresent || object.Imported || len(object.PrivateKeyPKCS8) != 0 {
				return errors.New("state.FusionGeneration has an invalid incomplete key state")
			}
			continue
		}
		if !object.PrivatePresent && !object.PublicPresent {
			return errors.New("state.FusionGeneration has an invalid object")
		}
		algorithm := FusionCryptoAlgorithm(object.Algorithm)
		validTag := FusionGenerationTag(byte(tag)+0x90) == tag
		if object.Imported {
			validTag = p.FusionSupportsImport(tag)
			algorithm = FusionImportAlgorithm(object.Algorithm)
		}
		if !p.FusionCrypto || algorithm == "" || !validTag ||
			object.PrivatePresent != (len(object.PrivateKeyPKCS8) != 0) {
			return errors.New("state.FusionGeneration has invalid key state")
		}
		if object.PrivatePresent {
			if _, err := object.RestorePrivateKey(); err != nil {
				return errors.New("state.FusionGeneration has an invalid private key")
			}
		}
	}
	return nil
}

func (p Profile) userSlots() []byte {
	slots := make([]byte, 0, len(mainSlots))
	for _, slot := range mainSlots {
		slots = append(slots, slot.slot)
	}
	if len(p.YubiKeyAlgorithms) != 0 && !(p.UsesLegacyYubiKeyCrypto() && p.Firmware[0] == 3) {
		for slot := byte(0x82); piv.IsRetiredSlot(piv.Slot(slot)); slot++ {
			slots = append(slots, slot)
		}
	}
	return slots
}

func validSlot(p Profile, slot Slot) bool {
	if slot.PrivateKey == "present" {
		if !slices.Contains(p.YubiKeyAlgorithms, slot.Algorithm) ||
			slot.Imported && !p.ImportsYubiKeyAlgorithm(slot.Algorithm) ||
			slot.PINPolicy < piv.PinPolicyNever || slot.PINPolicy > piv.PinPolicyAlways ||
			slot.TouchPolicy < piv.TouchPolicyNever || slot.TouchPolicy > piv.TouchPolicyCached {
			return false
		}
		if len(slot.PublicKey) == 0 || slot.PublicKey[0] != 0x7f {
			return false
		}
		if _, ok := FixedTLV(slot.PublicKey[1:], 0x49); !ok {
			return false
		}
		payload := append(iso7816.EncodeTLV(0x80, []byte{slot.Algorithm}), slot.PublicKey...)
		public, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, payload))
		if err != nil {
			return false
		}
		if !p.RetainsPrivateKey(slot.Algorithm) {
			return slot.PrivateKeyPKCS8 == nil
		}
		key, err := slot.RestorePrivateKey()
		return err == nil && piv.PublicKeysEqual(key.Public(), public)
	}
	expected := "unknown"
	if len(p.YubiKeyAlgorithms) != 0 {
		expected = Absent
	}
	return slot.PrivateKey == expected && slot.Algorithm == 0 && slot.PublicKey == nil &&
		slot.PINPolicy == 0 && slot.TouchPolicy == 0 && !slot.Imported && slot.PrivateKeyPKCS8 == nil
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
	if len(data) < 2 || data[0] != tag {
		return nil, false
	}
	switch length := data[1]; {
	case length < 0x80:
		if len(data)-2 == int(length) {
			return data[2:], true
		}
	case length == 0x81:
		if len(data) >= 3 && data[2] >= 0x80 && len(data)-3 == int(data[2]) {
			return data[3:], true
		}
	case length == 0x82:
		if len(data) >= 4 && data[2] != 0 && len(data)-4 == int(binary.BigEndian.Uint16(data[2:4])) {
			return data[4:], true
		}
	}
	return nil, false
}

func validateDefinition(p Profile) error {
	if !ValidModelID(p.ID) ||
		p.ReaderName == "" || len(p.ReaderName) > 128 || len(p.ATR) < 2 || len(p.ATR) > 33 ||
		p.MaxCommand < 1 || p.MaxCommand > 65535 || p.MaxResponse < 1 || p.MaxResponse > 256 ||
		p.MaxContinuationResponse < 0 || p.MaxContinuationResponse > 256 ||
		!validSource(p.Source) || !validFailureSW(p.SelectMissingSW) {
		return errors.New("model identity or limits are invalid")
	}
	switch p.Le {
	case "ignore", "chunk61", "strict6C":
	default:
		return errors.New("model.Le is invalid")
	}
	native := len(p.YubiKeyAlgorithms) != 0
	legacyCrypto := p.UsesLegacyYubiKeyCrypto()
	if err := validateQualifiedCrypto(p); err != nil {
		return err
	}
	if !validYubiKeyAlgorithms(p.SigningAlgorithms) {
		return errors.New("model signing algorithms are invalid")
	}
	for _, algorithm := range p.SigningAlgorithms {
		if algorithm == piv.AlgX25519 || !slices.Contains(p.YubiKeyAlgorithms, algorithm) {
			return errors.New("model signing algorithm is unsupported")
		}
	}
	referenceRetryCap := 15
	if native && !legacyCrypto {
		referenceRetryCap = 255
	}
	for _, limits := range []struct {
		value RetryLimits
		cap   int
	}{{p.PIN, referenceRetryCap}, {p.PUK, referenceRetryCap}, {p.MGM, 255}} {
		l := limits.value
		if l != (RetryLimits{}) && (l.Min < 1 || l.Max > limits.cap || l.Default < l.Min || l.Default > l.Max ||
			!validFailureSW(l.BlockedSW) || !validSource(l.Source)) {
			return errors.New("model retry limits are invalid")
		}
	}
	if p.PIN.Max == 0 {
		return errors.New("model does not define PIN retries")
	}
	if p.MGM.BlockOnLastFailure || p.MGM.ReferenceFormat != "" {
		return errors.New("model MGM cannot define a PIN or PUK policy")
	}
	if native {
		if p.Driver != YubiKeyDriver || p.Firmware == nil || p.PUK.Max == 0 ||
			ManagementKeySize(p.YubiKeyManagementAlgorithm) == 0 || !validYubiKeyAlgorithms(p.YubiKeyAlgorithms) {
			return errors.New("model native YubiKey capabilities are invalid")
		}
		for _, format := range []string{p.PIN.ReferenceFormat, p.PUK.ReferenceFormat} {
			switch format {
			case "", referenceBytes6To8, referenceASCII6To8:
			default:
				return errors.New("model reference format is invalid")
			}
		}
	} else if p.YubiKeyDeleteKey || p.YubiKeyManagementAlgorithm != 0 || p.PIN.ReferenceFormat != "" || p.PUK.ReferenceFormat != "" {
		return errors.New("model has unsupported native YubiKey capabilities")
	}
	if p.YubiKeyPagedConfigMask != 0 {
		firmware := Version{5, 7, 4}
		_, hasManagement := p.Applet(Management)
		if !native || !hasManagement || p.Firmware == nil || *p.Firmware != firmware || p.PIVVersion == nil || *p.PIVVersion != firmware ||
			p.YubiKeyPagedConfigMask != yubiKey574CapabilityMask || p.YubiKeyUSBMask != 0 || p.YubiKeyQualifiedCrypto {
			return errors.New("model has unsupported paged YubiKey device information")
		}
	}
	if err := validateYubiKeyImportAndAgreement(p); err != nil {
		return err
	}
	switch p.Driver {
	case FusionDriver:
		if p.AdapterKey != "safenet" || p.PUK.Max == 0 || p.MGM.Max == 0 ||
			p.FusionLifecycle && !p.FusionQualifiedReads || p.FusionCrypto && !p.FusionLifecycle ||
			!validFailureSW(p.UnselectedAdminSW) || !validFailureSW(p.ManagementRejectedSW) ||
			p.YubiKeyMetadataSW != 0 || p.YubiKeySerialSW != 0 || p.YubiKeyPUKStatusSW != 0 ||
			p.YubiKeyOCCMetadataSW != 0 || p.YubiKeyUSBMask != 0 || p.OTPSerial {
			return errors.New("SafeNet model capabilities are invalid")
		}
	case YubiKeyDriver:
		if p.AdapterKey != "yubikey" || p.PIVVersion == nil || p.MGM.Max != 0 || p.FusionQualifiedReads || p.FusionLifecycle || p.FusionCrypto ||
			(p.PUTDataChaining && !native) || p.UnselectedAdminSW != 0 || p.ManagementRejectedSW != 0 ||
			!validFailureSW(p.YubiKeyMetadataSW) || (p.YubiKeySerialSW != iso7816.SwSuccess && !validFailureSW(p.YubiKeySerialSW)) ||
			!validFailureSW(p.YubiKeyPUKStatusSW) || (p.YubiKeyOCCMetadataSW != 0 && !validFailureSW(p.YubiKeyOCCMetadataSW)) {
			return errors.New("YubiKey model capabilities are invalid")
		}
	default:
		return errors.New("model has an unknown driver")
	}

	aids, err := validateApplets(p)
	if err != nil {
		return err
	}
	return validateBindings(p, aids)
}

func validateQualifiedCrypto(p Profile) error {
	if !p.YubiKeyQualifiedCrypto {
		if p.PreservePINOnSelect || len(p.RSA2048FirstResponseChunks) != 0 {
			return errors.New("model has unsupported YubiKey crypto behavior")
		}
		return nil
	}
	if p.Driver != YubiKeyDriver || p.Firmware == nil || p.YubiKeyDeleteKey ||
		!slices.Contains(p.YubiKeyAlgorithms, piv.AlgECCP256) ||
		!slices.Contains(p.SigningAlgorithms, piv.AlgECCP256) {
		return errors.New("model qualified crypto capabilities are invalid")
	}
	switch *p.Firmware {
	case Version{3, 4, 9}, Version{4, 2, 8}:
		if p.YubiKeyMetadataSW != iso7816.SwInsNotSupported || p.YubiKeyManagementAlgorithm != piv.Alg3DES {
			return errors.New("model qualified legacy YubiKey capabilities are invalid")
		}
	case Version{5, 4, 3}:
	default:
		return errors.New("model qualified crypto firmware is invalid")
	}
	neo := *p.Firmware == (Version{3, 4, 9})
	if p.PreservePINOnSelect && !neo || neo && len(p.RSA2048FirstResponseChunks) != 0 ||
		slices.ContainsFunc(p.RSA2048FirstResponseChunks, func(n int) bool { return n < 1 || n > 256 }) {
		return errors.New("model qualified crypto response behavior is invalid")
	}
	return nil
}

func validateYubiKeyImportAndAgreement(p Profile) error {
	if !p.YubiKeyX25519Agreement && len(p.YubiKeyImportAlgorithms) == 0 {
		return nil
	}
	if p.Driver != YubiKeyDriver || p.YubiKeyPagedConfigMask == 0 ||
		p.YubiKeyX25519Agreement && !slices.Contains(p.YubiKeyAlgorithms, piv.AlgX25519) ||
		!validYubiKeyAlgorithms(p.YubiKeyImportAlgorithms) {
		return errors.New("model has unsupported YubiKey import or agreement capabilities")
	}
	for _, algorithm := range p.YubiKeyImportAlgorithms {
		switch algorithm {
		case piv.AlgECCP256, piv.AlgEd25519, piv.AlgX25519, piv.AlgRSA3072, piv.AlgRSA4096:
			if slices.Contains(p.YubiKeyAlgorithms, algorithm) && p.RetainsPrivateKey(algorithm) {
				continue
			}
		}
		return errors.New("model has unsupported YubiKey import algorithm")
	}
	return nil
}

func validYubiKeyAlgorithms(algorithms []byte) bool {
	var seen [256]bool
	for _, algorithm := range algorithms {
		if seen[algorithm] || YubiKeyCryptoAlgorithm(algorithm) == "" {
			return false
		}
		seen[algorithm] = true
	}
	return true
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
		switch app.Name {
		case PIV:
			if app.Channel != 0 || len(app.AID) == 0 {
				return nil, errors.New("model.Applets has an invalid PIV applet")
			}
		case OTP:
			if p.Driver != YubiKeyDriver || app.Channel != 0 || len(app.AID) == 0 {
				return nil, errors.New("model.Applets has an invalid OTP applet")
			}
		case Management:
			if p.Driver != YubiKeyDriver || app.Channel != 0 || len(app.AID) == 0 {
				return nil, errors.New("model.Applets has an invalid YubiKey Management applet")
			}
		case Admin:
			if p.Driver != FusionDriver || app.Channel != 1 || len(app.AID) == 0 {
				return nil, errors.New("model.Applets has an invalid SafeNet admin applet")
			}
		case Vendor:
			if p.Driver != FusionDriver || app.Channel != 2 || !app.AcceptEmpty {
				return nil, errors.New("model.Applets has an invalid SafeNet applet")
			}
		default:
			return nil, errors.New("model.Applets has an unknown applet")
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
	if p.OTPSerial && !names[OTP] {
		return nil, errors.New("model.Applets is missing the OTP applet")
	}
	if p.Driver == FusionDriver && (!names[Admin] || !names[Vendor]) {
		return nil, errors.New("model.Applets is missing a SafeNet applet")
	}
	return aids, nil
}

func validateBindings(p Profile, aids map[string]string) error {
	addresses := make(map[Address]bool)
	bound := make(map[string]bool)
	managementSupported := p.MGM.Max != 0 || p.YubiKeyManagementAlgorithm != 0
	for _, b := range p.Bindings {
		a := b.Address
		if addresses[a] || !validHex(a.Selector, 1, 4) || !validSource(b.Source) {
			return errors.New("model.Bindings has an invalid or duplicate address")
		}
		addresses[a] = true
		if b.Kind == Computed {
			isRetry := aids[a.AID] == Admin && a.Namespace == SafeNetMetadata &&
				(b.Property == "pin" || b.Property == "puk" || b.Property == "mgm")
			isSerial := p.FusionQualifiedReads && aids[a.AID] == PIV && a.Namespace == PIVData &&
				a.Selector == "FFF356" && b.Property == "serial"
			if b.Cell != "" || b.WriteMGM || b.ClearEmpty || b.AbsentSW != 0 || (!isRetry && !isSerial) {
				return errors.New("model.Bindings has an invalid computed binding")
			}
			continue
		}
		cell, exists := p.Cells[b.Cell]
		if !exists || aids[a.AID] != PIV || a.Namespace != PIVData || b.Kind != cell.Format ||
			!validFailureSW(b.AbsentSW) || b.Property != "" ||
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
		if aids[rule.AID] != PIV || rule.Namespace != PIVData || !validHex(rule.Prefix, 1, rule.SelectorLen) ||
			rule.SelectorLen < 1 || rule.SelectorLen > 4 || !validFailureSW(rule.SW) || !validSource(rule.Source) {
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

func validFailureSW(sw uint16) bool {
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
