package yubikey

import (
	"strconv"
	"strings"

	"github.com/PeculiarVentures/piv-go/adapters"
)

// The vendor SDK identifies YubiKey 4 FIPS by its 4.4.x firmware.
func isYubiKey4FIPS(major, minor int) bool {
	return major == 4 && minor == 4
}

func (d DeviceInfo) enoughModelFacts() bool {
	return d.HasFormFactor && d.USBSupported&deviceCapabilityPIV != 0 && d.FormFactor&deviceFormFactorSecurityKey == 0
}

// Model derives the signing model from Management device facts. It returns
// an empty string when a supported model cannot be established.
func (d DeviceInfo) Model() string {
	if d.FirmwareError != nil || d.ModelError != nil || !d.enoughModelFacts() {
		return ""
	}
	return d.modelName()
}

func (d DeviceInfo) modelName() string {
	parts := strings.SplitN(d.FirmwareVersion, ".", 4)
	if len(parts) < 3 {
		return ""
	}
	major, majorErr := strconv.Atoi(parts[0])
	minor, minorErr := strconv.Atoi(parts[1])
	patch, patchErr := strconv.Atoi(parts[2])
	if majorErr != nil || minorErr != nil || patchErr != nil {
		return ""
	}
	if isYubiKey4FIPS(major, minor) {
		return "YubiKey FIPS (4 Series)"
	}
	fips, err := d.pivFIPSIdentity()
	if err != nil {
		return ""
	}
	switch {
	case major == 3 && fips:
		return ""
	case major == 3:
		return "YubiKey NEO"
	case major == 4 && fips:
		return "YubiKey FIPS (4 Series)"
	case major == 4:
		return "YubiKey 4"
	case major < 5 || major > 6 || major == 5 && (minor == 0 || minor == 2 && patch < 3 || minor == 5 && patch < 2):
		return ""
	}
	// Yubikit identifies the NFC transport by presence of the supported
	// capabilities tag, independently of the application's capability mask.
	shape := d.FormFactor & 0x0F
	var name string
	switch shape {
	case 1:
		if d.HasNFCSupported {
			name = "YubiKey 5 NFC"
		} else {
			name = "YubiKey 5A"
		}
	case 2:
		name = "YubiKey 5 Nano"
	case 3:
		name = "YubiKey 5C"
		if d.HasNFCSupported {
			name += " NFC"
		}
	case 4:
		name = "YubiKey 5C Nano"
	case 5:
		name = "YubiKey 5Ci"
	default:
		return ""
	}
	if fips {
		return name + " FIPS"
	}
	if d.PINComplexity {
		return name + " - Enhanced PIN"
	}
	return name
}

// SigningDevice builds a signing snapshot from Management facts and the
// caller's explicit PIV applet version. Firmware comes from Management; a
// PIVVersion alone never establishes the physical firmware or model.
func (d DeviceInfo) SigningDevice(pivVersion string) adapters.SigningDevice {
	device := adapters.SigningDevice{Model: d.Model(), PIVVersion: pivVersion}
	if d.FirmwareError == nil {
		device.Firmware = d.FirmwareVersion
		if d.FirmwareVersion != "" && d.FirmwareSource != "" {
			device.Evidence = append(device.Evidence, adapters.SigningEvidence{
				Source: string(d.FirmwareSource), Reference: "YubiKey Management physical firmware version",
			})
		}
	}
	if device.Model != "" {
		device.Evidence = append(device.Evidence, adapters.SigningEvidence{
			Source: "management-model", Reference: "YubiKey Management form factor, capabilities and firmware",
		})
	}
	if pivVersion != "" {
		device.Evidence = append(device.Evidence, adapters.SigningEvidence{
			Source: "piv-get-version", Reference: "YubiKey PIV GET VERSION applet version",
		})
	}
	return device
}
