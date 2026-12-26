package fusion

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	modelID           = "safenet-fusion-4.00"
	fusionDoc         = "docs/safenet-fusion.md"
	adminApplet       = "admin"
	vendorApplet      = "vendor"
	metadataNamespace = "safenet.metadata"
)

type parameters struct {
	qualifiedReads       bool
	lifecycle            bool
	keyOperations        bool
	putDataChaining      bool
	unselectedAdminSW    uint16
	managementRejectedSW uint16
}

type modelDefinition struct {
	profile.Profile
	parameters
}

// Models returns the built-in SafeNet Fusion model definitions.
func Models() []driver.Model {
	p := model()
	if err := validateModel(p); err != nil {
		panic(fmt.Sprintf("invalid simulator model %s: %v", p.ID, err))
	}
	return []driver.Model{{Profile: p.Profile, Driver: Driver{parameters: p.parameters}}}
}

func model() modelDefinition {
	p := modelDefinition{
		Profile: profile.Common(),
		parameters: parameters{
			qualifiedReads:       true,
			lifecycle:            true,
			keyOperations:        true,
			putDataChaining:      true,
			unselectedAdminSW:    0x6881,
			managementRejectedSW: 0x6985,
		},
	}
	p.ID = modelID
	p.FactoryManagementKey = []byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	p.ReaderName = "SafeNet eToken Fusion (emulated)"
	p.AdapterKey = "safenet"
	p.Extended = true
	p.Le = "ignore"
	p.Source = profile.Hardware(fusionDoc)
	p.Evidence = append(p.Evidence,
		profile.Evidence{Kind: "hardware", Ref: fusionDoc, Behavior: "v4.00 admin applet, observed public reads and credential exchanges"},
		profile.Evidence{Kind: "hardware", Ref: fusionDoc + "#vendor-key-import-and-deletion", Behavior: "Component-wise import, container clears and retained key behavior"},
		profile.Evidence{Kind: "derived", Ref: fusionDoc + "#retired-slot-certificates", Behavior: "Retired slots share the standard certificate and mirror cell. Physical aliasing in these slots is unverified"},
		profile.Evidence{Kind: "hardware", Ref: fusionDoc + "#hardware-qualification-matrix", Behavior: "Authenticated RSA-1024 generation in empty slot 9A replies 6A80"},
		profile.Evidence{Kind: "derived", Ref: fusionDoc + "#hardware-qualification-matrix", Behavior: "The 9A RSA-1024 refusal extends to the other primary slots and preserves already populated slots"},
		profile.Evidence{Kind: "hardware", Ref: fusionDoc + "#p-384-key-generation", Behavior: "P-384 generation without parameters in empty 9A replies 6A80 and leaves incomplete key state"},
		profile.Evidence{Kind: "derived", Ref: fusionDoc + "#p-384-key-generation", Behavior: "The P-384 parameter requirement applies to all primary slots"},
		profile.Evidence{Kind: "hardware", Ref: fusionDoc + "#rsa-private-operation-transport", Behavior: "One extended RSA-3072 signing APDU in 83 loses its response. Short chained signing succeeds"},
		profile.Evidence{Kind: "derived", Ref: fusionDoc + "#rsa-private-operation-transport", Behavior: "Extended RSA-3072 response loss applies to the other modeled slots by extrapolation from 83"},
		profile.Evidence{Kind: "synthetic", Ref: fusionDoc + "#hardware-qualification-matrix", Behavior: "RSA-2048 generation succeeds by default in the simulator. Three physical attempts lost their replies, with no functioning key confirmed"},
		profile.Evidence{Kind: "synthetic", Ref: fusionDoc + "#management-key-retry-status-and-rotation", Behavior: "A management key write with an unsupported length returns 6A80 in the simulator. The physical failure mode is unresolved"},
	)
	p.PIN = profile.RetryLimits{Min: 1, Max: 15, Default: 5, BlockedSW: 0x6983, Source: profile.Assumed(fusionDoc + "#reset-and-credential-hardware-checks")}
	p.PUK = p.PIN
	p.MGM = profile.RetryLimits{Min: 1, Max: 16, Default: 16, BlockedSW: 0x6983, Source: profile.Assumed(fusionDoc + "#wrong-management-key-on-the-tested-fusion-piv")}
	adminAID := []byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00}
	adminAIDHex := fmt.Sprintf("%X", adminAID)
	p.Applets = append(p.Applets,
		profile.Applet{Name: adminApplet, AID: adminAID, Channel: 1, Source: profile.Assumed(profile.SpecRef)},
		profile.Applet{Name: vendorApplet, Channel: 2, AcceptEmpty: true, Source: profile.Assumed(profile.SpecRef)},
	)
	// FCI returned by the Fusion PIV applet on SELECT.
	p.Applets[0].FCI = []byte{
		0x61, 0x11, 0x4f, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
		0x79, 0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08,
	}
	addPublicViews(&p.Profile, "5FC102", "FFF302", "chuid", false, profile.Hardware(fusionDoc+"#chuid-on-the-tested-device"))
	for _, slot := range profile.PrimarySlots() {
		object, _ := piv.ObjectIDForSlot(piv.Slot(slot))
		source := profile.Assumed(fusionDoc + "#certificate-lifecycle-on-the-tested-device")
		if slot == 0x9c {
			source = profile.Hardware(fusionDoc + "#certificate-lifecycle-on-the-tested-device")
		}
		addPublicViews(&p.Profile, fmt.Sprintf("%06X", object), fmt.Sprintf("FFF3%02X", byte(object)), fmt.Sprintf("slot%02x-cert", slot), true, source)
	}
	first, _ := piv.ObjectIDForSlot(0x82)
	last, _ := piv.ObjectIDForSlot(0x95)
	for _, mirror := range publicMirrors() {
		if mirror.Object >= first && mirror.Object <= last {
			addPublicViews(&p.Profile,
				fmt.Sprintf("%06X", mirror.Object), fmt.Sprintf("FFF3%02X", mirror.Selector),
				fmt.Sprintf("object-%02X", byte(mirror.Object)), true, profile.Assumed(fusionDoc),
			)
		}
	}
	mirrorOnly := []string{"0D", "22", "23"}
	for _, selector := range mirrorOnly {
		absentSW, source := uint16(0x6a80), profile.Assumed(fusionDoc)
		if selector == "23" {
			absentSW, source = 0x6a82, profile.Hardware(fusionDoc)
		}
		p.AddPIVCell("mirror-"+selector, "FFF3"+selector, profile.CellRule{Format: profile.PIV53, WrapDER: true, MaxSize: 16 << 10}, absentSW, true, source)
	}
	p.AddPIVCell("label", "5FFF12", profile.CellRule{Format: profile.Raw, MaxSize: 256}, 0x6a82, false, profile.Hardware(fusionDoc))
	p.Bindings = append(p.Bindings,
		profile.Binding{Address: profile.Address{AID: profile.PIVAIDHex, Namespace: profile.PIVData, Selector: "FFF355"}, Cell: "label", Kind: profile.Raw, AbsentSW: 0x6a82, Source: profile.Hardware(fusionDoc)},
		profile.Binding{Address: profile.Address{AID: profile.PIVAIDHex, Namespace: profile.PIVData, Selector: "FFF356"}, Kind: profile.Computed, Property: "serial", Source: profile.Hardware(fusionDoc)},
	)
	p.Bindings = append(p.Bindings,
		profile.Binding{Address: profile.Address{AID: adminAIDHex, Namespace: metadataNamespace, Selector: "FF8180"}, Kind: profile.Computed, Property: "pin", Source: profile.Hardware(fusionDoc)},
		profile.Binding{Address: profile.Address{AID: adminAIDHex, Namespace: metadataNamespace, Selector: "FF8181"}, Kind: profile.Computed, Property: "puk", Source: profile.Hardware(fusionDoc)},
		profile.Binding{Address: profile.Address{AID: adminAIDHex, Namespace: metadataNamespace, Selector: "FF840B"}, Kind: profile.Computed, Property: "mgm", Source: profile.Hardware(fusionDoc)},
	)
	addPublicAbsences(&p.Profile)
	return p
}

func addPublicViews(p *profile.Profile, standard, mirror, name string, wrapDER bool, source profile.Source) {
	rule := profile.CellRule{Format: profile.PIV53, WrapDER: wrapDER, MaxSize: 16 << 10}
	p.AddPIVCell(name, standard, rule, 0x6a80, true, source)

	p.Bindings = append(p.Bindings, profile.Binding{
		Address: profile.Address{AID: profile.PIVAIDHex, Namespace: profile.PIVData, Selector: mirror},
		Cell:    name, Kind: profile.PIV53, AbsentSW: 0x6a80,
		WriteMGM: true, ClearEmpty: true, Source: source,
	})
}

func addPublicAbsences(p *profile.Profile) {
	aid := profile.PIVAIDHex
	source := profile.Hardware(fusionDoc)
	add := func(tag string, status uint16) {
		if _, bound := p.Binding(profile.Address{AID: aid, Namespace: profile.PIVData, Selector: tag}); !bound {
			p.Absence = append(p.Absence, profile.AbsenceRule{AID: aid, Namespace: profile.PIVData, Prefix: tag, SelectorLen: 3, SW: status, Source: source})
		}
	}
	for _, mirror := range publicMirrors() {
		selector := mirror.Selector
		add(fmt.Sprintf("FFF3%02X", selector), 0x6a80)
		// The corresponding 5FC1 selectors were also probed individually.
		status := uint16(0x6a80)
		if selector == 0x04 || selector == 0x27 || selector >= 0x40 {
			status = 0x6a82
		}
		add(fmt.Sprintf("5FC1%02X", selector), status)
	}
}

func validateModel(p modelDefinition) error {
	if p.AdapterKey != "safenet" || p.PUK.Max == 0 || p.MGM.Max == 0 ||
		p.ManagementAlgorithm != 0 || len(p.FactoryManagementKey) != profile.ManagementKeySize(piv.AlgAES128) ||
		p.lifecycle && !p.qualifiedReads || p.keyOperations && !p.lifecycle ||
		!profile.ValidFailureSW(p.unselectedAdminSW) || !profile.ValidFailureSW(p.managementRejectedSW) {
		return errors.New("SafeNet model capabilities are invalid")
	}
	if p.PIN.Max > 15 || p.PUK.Max > 15 || p.PIN.ReferenceFormat != "" || p.PUK.ReferenceFormat != "" {
		return errors.New("SafeNet model reference capabilities are invalid")
	}

	admin, hasAdmin := p.Applet(adminApplet)
	vendor, hasVendor := p.Applet(vendorApplet)
	if !hasAdmin || !hasVendor {
		return errors.New("model.Applets is missing a SafeNet applet")
	}
	if admin.Channel != 1 || len(admin.AID) == 0 {
		return errors.New("model.Applets has an invalid SafeNet admin applet")
	}
	if vendor.Channel != 2 || !vendor.AcceptEmpty {
		return errors.New("model.Applets has an invalid SafeNet applet")
	}
	for _, app := range p.Applets {
		switch app.Name {
		case profile.PIV, adminApplet, vendorApplet:
		default:
			return errors.New("model.Applets has an unknown applet")
		}
	}

	pivApplet, _ := p.Applet(profile.PIV)
	adminAID, pivAID := fmt.Sprintf("%X", admin.AID), fmt.Sprintf("%X", pivApplet.AID)
	for _, b := range p.Bindings {
		if b.Kind != profile.Computed {
			continue
		}
		a := b.Address
		isRetry := a.AID == adminAID && a.Namespace == metadataNamespace &&
			(b.Property == "pin" || b.Property == "puk" || b.Property == "mgm")
		isSerial := p.qualifiedReads && a.AID == pivAID && a.Namespace == profile.PIVData &&
			a.Selector == "FFF356" && b.Property == "serial"
		if !isRetry && !isSerial {
			return errors.New("model.Bindings has an invalid computed binding")
		}
	}
	return nil
}
