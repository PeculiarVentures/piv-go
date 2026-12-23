package profile

import (
	"slices"
	"testing"
)

func TestFusionSupportsImportChecksRetiredAlias(t *testing.T) {
	const generation = 0xff9011 // Retired slot 83.
	p, ok := Lookup(FusionID)
	if !ok || !p.FusionSupportsImport(generation) {
		t.Fatal("the built-in Fusion profile does not support import in slot 83")
	}
	mirror := Address{hexBytes(pivAID), PIVData, "FFF327"}
	index := slices.IndexFunc(p.Bindings, func(binding Binding) bool { return binding.Address == mirror })
	if index < 0 {
		t.Fatal("the built-in Fusion profile is missing binding FFF327")
	}
	p.Bindings[index].Cell = "object-0D" // Slot 82's cell.
	if p.FusionSupportsImport(generation) {
		t.Fatal("slot 83 import accepted a mirror alias to slot 82")
	}
	p.Bindings = slices.Delete(p.Bindings, index, index+1)
	if p.FusionSupportsImport(generation) {
		t.Fatal("slot 83 import accepted a missing mirror alias")
	}
	if !p.FusionSupportsImport(0xff9010) {
		t.Fatal("slot 82 import rejected despite its intact mirror alias")
	}
}
