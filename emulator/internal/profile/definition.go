package profile

import (
	"bytes"
	"fmt"
)

const (
	SpecRef   = "docs/emulator.md#modeled-apdus"
	PIVAIDHex = "A000000308000010000100"
)

var pivAID = []byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00}

func PIVAID() []byte { return bytes.Clone(pivAID) }

func Synthetic(ref string) Source { return Source{"synthetic", ref} }
func Assumed(ref string) Source   { return Source{"assumed", ref} }
func Hardware(ref string) Source  { return Source{"hardware", ref} }

// Common supplies the shared PIV defaults. Each vendor supplies the model
// identity, credentials and object bindings.
func Common() Profile {
	return Profile{
		ATR:             []byte{0x3b, 0x07, 'P', 'I', 'V', '-', 'S', 'I', 'M'},
		MaxCommand:      16<<10 + 16,
		MaxResponse:     256,
		SelectMissingSW: 0x6a82,
		Applets:         []Applet{{Name: PIV, AID: PIVAID(), PartialLength: 9, ResetAuth: true, Source: Assumed(SpecRef)}},
		Cells:           make(map[string]CellRule),
		Evidence: []Evidence{
			{"synthetic", "docs/emulator.md#create-a-test-card", "ATR, generated serial and test credential fixtures"},
		},
	}
}

func (p *Profile) AddPIVCell(name, selector string, rule CellRule, absentSW uint16, write bool, source Source) {
	p.Cells[name] = rule
	applet, _ := p.Applet(PIV)
	p.Bindings = append(p.Bindings, Binding{
		Address: Address{hexBytes(applet.AID), PIVData, selector},
		Cell:    name, Kind: rule.Format, AbsentSW: absentSW,
		WriteMGM: write, ClearEmpty: write, Source: source,
	})
}

func hexBytes(data []byte) string { return fmt.Sprintf("%X", data) }
