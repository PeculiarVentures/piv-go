// Package vendors registers the drivers and their canonical models.
package vendors

import (
	"fmt"
	"maps"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/fusion"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/yubikey"
)

var models = register(fusion.Models(), yubikey.Models())

func register(vendors ...[]driver.Model) map[string]driver.Model {
	list := make(map[string]driver.Model)
	for _, family := range vendors {
		for _, model := range family {
			id := model.Profile.ID
			if err := profile.ValidateDefinition(model.Profile); err != nil {
				panic(fmt.Sprintf("invalid simulator model %q: %v", id, err))
			}
			if _, exists := list[id]; exists {
				panic(fmt.Sprintf("duplicate simulator model %q", id))
			}
			list[id] = model
		}
	}
	return list
}

// IDs returns the canonical model names in sorted order.
func IDs() []string { return slices.Sorted(maps.Keys(models)) }

// Lookup returns a copy of the model and its stateless driver.
func Lookup(id string) (profile.Profile, driver.Driver, bool) {
	e, ok := models[id]
	return e.Profile.Clone(), e.Driver, ok
}
