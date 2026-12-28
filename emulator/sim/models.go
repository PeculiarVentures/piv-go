package sim

import (
	"fmt"
	"strings"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/vendors"
)

// Version is a major, minor and patch version.
type Version = profile.Version

// Source describes the evidence for a modeled behavior. Kind is hardware for a
// physical observation, derived for a documented or inferred behavior, and
// synthetic for behavior supplied by the simulator.
type Source = profile.Evidence

// ModelInfo describes a built-in card model and the sources for its behavior.
// Unknown firmware and PIV applet versions are nil.
type ModelInfo struct {
	ID                 string   `json:"id"`
	ReaderName         string   `json:"readerName"`
	AdapterKey         string   `json:"adapterKey"`
	Firmware           *Version `json:"firmware"`
	PIVVersion         *Version `json:"pivVersion"`
	ATR                []byte   `json:"atr"`
	HasPUK             bool     `json:"hasPuk"`
	ManagementKeyBytes int      `json:"managementKeyBytes"`
	Sources            []Source `json:"sources"`
}

// Models returns a copy of each supported model's public information in ID order.
func Models() []ModelInfo {
	ids := vendors.IDs()
	models := make([]ModelInfo, 0, len(ids))
	for _, id := range ids {
		info, _ := LookupModel(id)
		models = append(models, info)
	}
	return models
}

// LookupModel returns a copy of the public information for the exact model ID.
func LookupModel(id string) (ModelInfo, bool) {
	p, _, ok := vendors.Lookup(id)
	if !ok {
		return ModelInfo{}, false
	}
	return ModelInfo{
		ID: p.ID, ReaderName: p.ReaderName, AdapterKey: p.AdapterKey,
		Firmware: p.Firmware, PIVVersion: p.PIVVersion, ATR: p.ATR, HasPUK: p.PUK.Max != 0,
		ManagementKeyBytes: managementCredentialSize(p), Sources: p.Evidence,
	}, true
}

func resolveModel(id string) (profile.Profile, driver.Driver, error) {
	p, impl, ok := vendors.Lookup(id)
	if !ok {
		return profile.Profile{}, nil, fmt.Errorf("sim: unknown model (available models: %s)", strings.Join(vendors.IDs(), ", "))
	}
	return p, impl, nil
}
