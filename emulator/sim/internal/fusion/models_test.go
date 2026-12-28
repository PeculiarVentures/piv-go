package fusion

import (
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
)

func TestFusionSupportsImportChecksRetiredAlias(t *testing.T) {
	const generation = 0xff9011 // Retired slot 83.
	p := model()
	if !p.supportsImport(generation) {
		t.Fatal("the built-in Fusion profile does not support import in slot 83")
	}
	mirror := profile.Address{AID: profile.PIVAIDHex, Namespace: profile.PIVData, Selector: "FFF327"}
	index := slices.IndexFunc(p.Bindings, func(binding profile.Binding) bool { return binding.Address == mirror })
	if index < 0 {
		t.Fatal("the built-in Fusion profile is missing binding FFF327")
	}
	p.Bindings[index].Cell = "object-0D" // Slot 82's cell.
	if p.supportsImport(generation) {
		t.Fatal("slot 83 import accepted a mirror alias to slot 82")
	}
	p.Bindings = slices.Delete(p.Bindings, index, index+1)
	if p.supportsImport(generation) {
		t.Fatal("slot 83 import accepted a missing mirror alias")
	}
	if !p.supportsImport(0xff9010) {
		t.Fatal("slot 82 import rejected despite its intact mirror alias")
	}
}
