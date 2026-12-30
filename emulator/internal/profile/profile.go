// Package profile defines the simulator’s shared model definition and card state.
package profile

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"

	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	PIV     = "piv"
	PIVData = "piv.data"

	PIV53    = "piv-53"
	Raw      = "raw"
	Computed = "computed"
	Absent   = "absent"

	MaxSnapshotBytes = 1 << 20
)

type Source struct {
	Kind string
	Ref  string
}

// Evidence records the origin and scope of a modeled behavior.
type Evidence struct {
	Kind     string `json:"kind"`
	Ref      string `json:"ref"`
	Behavior string `json:"behavior"`
}

type Version [3]byte

const (
	ReferenceBytes6To8 = "bytes-6-to-8"
	ReferenceASCII6To8 = "ascii-6-to-8"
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
	// Sparse cells are omitted from saved state when absent.
	Sparse bool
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
	ReaderName           string
	AdapterKey           string
	ATR                  []byte
	Firmware             *Version
	PIVVersion           *Version
	Extended             bool
	MaxCommand           int
	MaxResponse          int
	ManagementAlgorithm  byte
	FactoryManagementKey []byte
	TracksPINFresh       bool
	Le                   string
	SelectMissingSW      uint16
	Applets              []Applet
	Cells                map[string]CellRule
	Bindings             []Binding
	Absence              []AbsenceRule
	PIN                  RetryLimits
	PUK                  RetryLimits
	MGM                  RetryLimits
	Source               Source
	Evidence             []Evidence
	// AttestationAlgorithms lists supported explicit synthetic issuer choices.
	AttestationAlgorithms []byte

	// A zero continuation limit uses MaxResponse. Saturation advertises FF,
	// rather than 00, when more than 255 bytes remain.
	MaxContinuationResponse int  `json:",omitempty"`
	SaturateResponseHint    bool `json:",omitempty"`
	// Some cards report the counter on empty VERIFY even after authentication.
	PINStatusAlwaysCounter bool `json:",omitempty"`
	// PreservePINOnSelect keeps PIN Once verified across successful SELECTs.
	PreservePINOnSelect bool `json:",omitempty"`
}

func (p Profile) Clone() Profile {
	p.Evidence = slices.Clone(p.Evidence)
	p.AttestationAlgorithms = slices.Clone(p.AttestationAlgorithms)
	p.ATR = bytes.Clone(p.ATR)
	p.FactoryManagementKey = bytes.Clone(p.FactoryManagementKey)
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
	Present bool
	Data    []byte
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

type Retry struct {
	Value   []byte
	Max     int
	Left    int
	Blocked bool
}

// State retains the built-in cards' version 3 fields.
type State struct {
	Cells            map[string]Cell
	Slots            map[byte]Slot
	PIN              Retry
	PUK              Retry
	MGM              Retry
	FusionGeneration map[uint]FusionGenerationObject `json:",omitempty"`

	// Native YubiKey management authentication has no retry counter.
	ManagementAlgorithm   byte   `json:",omitempty"`
	ManagementKey         []byte `json:",omitempty"`
	ManagementTouchPolicy byte   `json:",omitempty"`

	// A driver that uses Vendor validates its own payload before publication
	// and on reopen. The built-in v3 models keep it empty.
	Vendor json.RawMessage `json:",omitempty"`
}

// SetCell records a cell in the state's writable map, omitting absent sparse cells.
func (s *State) SetCell(id string, rule CellRule, cell Cell) {
	if rule.Sparse && !cell.Present {
		delete(s.Cells, id)
		return
	}
	s.Cells[id] = cell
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
	s.Vendor = bytes.Clone(s.Vendor)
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

// FusionGenerationState tracks the independently cleared 7F48 and 7F49
// objects.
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
	Imported        bool   `json:",omitempty"`
	// Incomplete marks the observed failed P-384 generation state in slot 9A.
	Incomplete bool `json:",omitempty"`
}
