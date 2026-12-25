// Package profile defines materialized card profiles and their synthetic fixtures.
package profile

import (
	"bytes"
	"maps"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	FusionDriver  = "safenet-fusion@1"
	YubiKeyDriver = "yubikey@1"

	PIV        = "piv"
	Admin      = "admin"
	Vendor     = "vendor"
	OTP        = "otp"
	Management = "management"

	PIVData         = "piv.data"
	SafeNetMetadata = "safenet.metadata"

	PIV53          = "piv-53"
	Raw            = "raw"
	Computed       = "computed"
	CertificateDER = "certificate-der"
	Absent         = "absent"
	Malformed      = "malformed"

	MaxSnapshotBytes = 1 << 20
)

type Source struct {
	Kind string
	Ref  string
}

type Version [3]byte

const (
	referenceBytes6To8 = "bytes-6-to-8"
	referenceASCII6To8 = "ascii-6-to-8"
)

type RetryLimits struct {
	Min       int
	Max       int
	Default   int
	BlockedSW uint16
	Source    Source
	// BlockOnLastFailure returns BlockedSW on the attempt that exhausts retries.
	BlockOnLastFailure bool `json:",omitempty"`
	// ReferenceFormat constrains stored PIN or PUK values. Empty preserves
	// the original profile's reference validation.
	ReferenceFormat string `json:",omitempty"`
}

type Applet struct {
	Name          string
	AID           []byte
	Channel       uint8
	Initial       bool
	AcceptEmpty   bool
	PartialLength int
	ResetAuth     bool
	FCI           []byte
	Source        Source
}

// Address preserves the original byte lengths through uppercase hex identifiers.
type Address struct {
	AID       string
	Namespace string
	Selector  string
}

type Binding struct {
	Address    Address
	Cell       string
	Kind       string
	Property   string
	AbsentSW   uint16
	WriteMGM   bool
	ClearEmpty bool
	Source     Source
}

type CellRule struct {
	Format  string
	WrapDER bool
	MaxSize int
}

type AbsenceRule struct {
	AID         string
	Namespace   string
	Prefix      string
	SelectorLen int
	SW          uint16
	Source      Source
}

// Profile is the resolved built-in definition used by a virtual card.
type Profile struct {
	ID                   string
	Driver               string
	ReaderName           string
	AdapterKey           string
	ATR                  []byte
	Firmware             *Version
	PIVVersion           *Version
	Extended             bool
	MaxCommand           int
	MaxResponse          int
	Le                   string
	PUTDataChaining      bool
	SelectMissingSW      uint16
	UnselectedAdminSW    uint16
	ManagementRejectedSW uint16
	YubiKeyMetadataSW    uint16
	YubiKeySerialSW      uint16
	YubiKeyPUKStatusSW   uint16
	OTPSerial            bool
	Applets              []Applet
	Cells                map[string]CellRule
	Bindings             []Binding
	Absence              []AbsenceRule
	PIN                  RetryLimits
	PUK                  RetryLimits
	MGM                  RetryLimits
	Source               Source
	// FusionQualifiedReads enables the Fusion wire forms added after the first snapshots.
	FusionQualifiedReads bool `json:",omitempty"`
	FusionLifecycle      bool `json:",omitempty"`
	FusionCrypto         bool `json:",omitempty"`

	// A zero continuation limit uses MaxResponse. Saturation advertises FF,
	// rather than 00, when more than 255 bytes remain.
	MaxContinuationResponse int  `json:",omitempty"`
	SaturateResponseHint    bool `json:",omitempty"`
	// Some cards report the counter on empty VERIFY even after authentication.
	PINStatusAlwaysCounter bool   `json:",omitempty"`
	YubiKeyOCCMetadataSW   uint16 `json:",omitempty"`
	YubiKeyUSBMask         byte   `json:",omitempty"`
	// A nonzero mask enables paged Management READ CONFIG and supplies both USB and NFC capability masks.
	YubiKeyPagedConfigMask uint16 `json:",omitempty"`

	// A nonempty algorithm list opts the profile into native YubiKey PIV mutations.
	YubiKeyAlgorithms          []byte `json:",omitempty"`
	YubiKeyDeleteKey           bool   `json:",omitempty"`
	YubiKeyManagementAlgorithm byte   `json:",omitempty"`
	YubiKeyQualifiedCrypto     bool   `json:",omitempty"`
	YubiKeyX25519Agreement     bool   `json:",omitempty"`
	YubiKeyImportAlgorithms    []byte `json:",omitempty"`
	// PreservePINOnSelect keeps PIN Once verified across successful SELECTs.
	PreservePINOnSelect bool `json:",omitempty"`
	// RSA2048FirstResponseChunks lists observed lengths for the first response frame.
	RSA2048FirstResponseChunks []int `json:",omitempty"`
	// SigningAlgorithms lists the PIV algorithms enabled for signing.
	SigningAlgorithms []byte `json:",omitempty"`
	// InitialSigningKeys provisions fixture keys for legacy crypto images.
	InitialSigningKeys map[byte]byte `json:",omitempty"`
}

func (p Profile) Clone() Profile {
	p.ATR = bytes.Clone(p.ATR)
	p.YubiKeyAlgorithms = bytes.Clone(p.YubiKeyAlgorithms)
	p.YubiKeyImportAlgorithms = bytes.Clone(p.YubiKeyImportAlgorithms)
	p.RSA2048FirstResponseChunks = append([]int(nil), p.RSA2048FirstResponseChunks...)
	p.SigningAlgorithms = bytes.Clone(p.SigningAlgorithms)
	p.InitialSigningKeys = maps.Clone(p.InitialSigningKeys)
	if p.Firmware != nil {
		v := *p.Firmware
		p.Firmware = &v
	}
	if p.PIVVersion != nil {
		v := *p.PIVVersion
		p.PIVVersion = &v
	}
	p.Applets = append([]Applet(nil), p.Applets...)
	for i := range p.Applets {
		p.Applets[i].AID = bytes.Clone(p.Applets[i].AID)
		p.Applets[i].FCI = bytes.Clone(p.Applets[i].FCI)
	}
	p.Cells = maps.Clone(p.Cells)
	p.Bindings = append([]Binding(nil), p.Bindings...)
	p.Absence = append([]AbsenceRule(nil), p.Absence...)
	return p
}

// UsesLegacyYubiKeyCrypto reports whether lifecycle commands are enabled on a
// qualified YubiKey NEO or YubiKey 4, which lack native PIV metadata.
func (p Profile) UsesLegacyYubiKeyCrypto() bool {
	return p.YubiKeyQualifiedCrypto && p.Firmware != nil && p.Firmware[0] < 5
}

func (p Profile) ImportsYubiKeyAlgorithm(algorithm byte) bool {
	return (p.YubiKeyQualifiedCrypto && algorithm == piv.AlgECCP256) || slices.Contains(p.YubiKeyImportAlgorithms, algorithm)
}

func (p Profile) RetainsPrivateKey(algorithm byte) bool {
	return (p.YubiKeyX25519Agreement && algorithm == piv.AlgX25519) || slices.Contains(p.SigningAlgorithms, algorithm)
}

func (p Profile) HasPrivateKeyOperations() bool {
	return p.YubiKeyX25519Agreement || len(p.SigningAlgorithms) != 0
}

func (p Profile) Applet(name string) (Applet, bool) {
	for _, applet := range p.Applets {
		if applet.Name == name {
			return applet, true
		}
	}
	return Applet{}, false
}

func (p Profile) Binding(address Address) (Binding, bool) {
	for _, binding := range p.Bindings {
		if binding.Address == address {
			return binding, true
		}
	}
	return Binding{}, false
}

type Cell struct {
	Present   bool
	Data      []byte
	Malformed bool
}

type Slot struct {
	PrivateKey  string
	Algorithm   byte   `json:",omitempty"`
	PublicKey   []byte `json:",omitempty"` // Complete 7F49 template.
	PINPolicy   byte   `json:",omitempty"`
	TouchPolicy byte   `json:",omitempty"`
	Imported    bool   `json:",omitempty"`
	// Only keys for modeled private operations include material.
	PrivateKeyPKCS8 []byte `json:",omitempty"`
}

func (s Slot) RestorePrivateKey() (cardcrypto.Key, error) {
	algorithm := YubiKeyCryptoAlgorithm(s.Algorithm)
	if s.Imported {
		return cardcrypto.ParseImportedPKCS8(algorithm, s.PrivateKeyPKCS8)
	}
	return cardcrypto.ParsePKCS8(algorithm, s.PrivateKeyPKCS8)
}

type Retry struct {
	Value   []byte
	Max     int
	Left    int
	Blocked bool
}

type State struct {
	Cells            map[string]Cell
	Slots            map[byte]Slot
	PIN              Retry
	PUK              Retry
	MGM              Retry
	FusionGeneration map[uint]FusionGenerationObject `json:",omitempty"`

	// Native YubiKey management authentication has no retry counter.
	ManagementAlgorithm byte   `json:",omitempty"`
	ManagementKey       []byte `json:",omitempty"`
}

func (s State) Clone() State {
	s.Cells = maps.Clone(s.Cells)
	s.FusionGeneration = maps.Clone(s.FusionGeneration)
	for tag, object := range s.FusionGeneration {
		object.PrivateKeyPKCS8 = bytes.Clone(object.PrivateKeyPKCS8)
		s.FusionGeneration[tag] = object
	}
	for key, cell := range s.Cells {
		cell.Data = bytes.Clone(cell.Data)
		s.Cells[key] = cell
	}
	s.Slots = maps.Clone(s.Slots)
	for key, slot := range s.Slots {
		slot.PublicKey = bytes.Clone(slot.PublicKey)
		slot.PrivateKeyPKCS8 = bytes.Clone(slot.PrivateKeyPKCS8)
		s.Slots[key] = slot
	}
	s.PIN.Value = bytes.Clone(s.PIN.Value)
	s.PUK.Value = bytes.Clone(s.PUK.Value)
	s.MGM.Value = bytes.Clone(s.MGM.Value)
	s.ManagementKey = bytes.Clone(s.ManagementKey)
	return s
}

// ManagementKeySize returns the native management key length, or zero for an
// unsupported algorithm.
func ManagementKeySize(algorithm byte) int {
	switch algorithm {
	case piv.Alg3DES, piv.AlgAES192:
		return 24
	case piv.AlgAES128:
		return 16
	case piv.AlgAES256:
		return 32
	default:
		return 0
	}
}

// YubiKeyDefaultPINPolicy returns the default PIN policy for a PIV slot.
func YubiKeyDefaultPINPolicy(reference piv.Slot) byte {
	switch reference {
	case piv.SlotSignature:
		return piv.PinPolicyAlways
	case piv.SlotCardAuth:
		return piv.PinPolicyNever
	default:
		return piv.PinPolicyOnce
	}
}

// YubiKeyCryptoAlgorithm maps a native generation identifier to a key type.
func YubiKeyCryptoAlgorithm(algorithm byte) cardcrypto.Algorithm {
	switch algorithm {
	case piv.AlgRSA1024:
		return cardcrypto.RSA1024
	case piv.AlgRSA2048:
		return cardcrypto.RSA2048
	case piv.AlgRSA3072:
		return cardcrypto.RSA3072
	case piv.AlgRSA4096:
		return cardcrypto.RSA4096
	case piv.AlgECCP256:
		return cardcrypto.ECDSAP256
	case piv.AlgECCP384:
		return cardcrypto.ECDSAP384
	case piv.AlgEd25519:
		return cardcrypto.Ed25519
	case piv.AlgX25519:
		return cardcrypto.X25519
	default:
		return ""
	}
}

// Spec is an image composed from named cells and optional initial retry overrides.
type Spec struct {
	ID        string
	ProfileID string
	Cells     map[string]CellSpec
	Retries   RetrySpec
	// FusionGeneration seeds synthetic presence markers by vendor object ID.
	FusionGeneration map[uint]FusionGenerationState
}

// FusionGenerationState tracks the independently cleared 7F48 and 7F49
// objects. Presence is synthetic and carries no key material.
type FusionGenerationState struct {
	PrivatePresent bool
	PublicPresent  bool
}

// FusionGenerationObject keeps key material separate from the certificate
// and mirror. A partially cleared object retains its algorithm and origin.
type FusionGenerationObject struct {
	FusionGenerationState
	Algorithm       byte   `json:",omitempty"`
	PrivateKeyPKCS8 []byte `json:",omitempty"`
	Imported        bool   `json:",omitempty"` // Omitted in legacy snapshots.
	// Incomplete marks the observed failed P-384 generation state in slot 9A.
	Incomplete bool `json:",omitempty"`
}

// CellSpec supplies either an artifact reference or bytes in the named format.
// An omitted cell and the Absent format both initialize an absent value.
type CellSpec struct {
	ArtifactID string
	Format     string
	Data       []byte
}

// RetrySpec overrides the profile's default counters. A nil field keeps the default.
type RetrySpec struct {
	PIN *RetryInit
	PUK *RetryInit
	MGM *RetryInit
}

// RetryInit records the configured limit and the initial number of attempts left.
type RetryInit struct {
	Max  int
	Left int
}

type Artifact struct {
	ID     string
	Format string
	Data   []byte
	Source Source
}
