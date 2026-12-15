package profile

import (
	"bytes"
	_ "embed"
	"fmt"
	"maps"
	"slices"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

const (
	FusionID            = "fusion-lab@1"
	SplitID             = "safenet-split-lab@1"
	NEOID               = "neo-lab@1"
	YubiKey4ID          = "yubikey4-4-2-8@1"
	QualifiedNEOID      = "neo-lab@2"
	QualifiedYubiKey4ID = "yubikey4-4-2-8@2"

	CHUIDArtifact       = "chuid-synthetic@1"
	CertificateArtifact = "certificate-synthetic@1"
	PublicKeyArtifact   = "public-key-synthetic@1"

	specRef                    = "docs/emulator.md#modeled-apdus"
	fusionDoc                  = "docs/safenet-fusion.md"
	deviceInfoDoc              = "docs/architecture.md#device-information-qualification"
	yubiKey4Qualification      = "docs/releases/v0.9.0.md#qualification"
	legacyYubiKeyQualification = "docs/emulator.md#hardware-qualified-yubikey-profiles"
)

var (
	// The fixtures were produced from a generated P-256 key, a synthetic
	// self-signed certificate and an emulator-specific CHUID. Only public data
	// is retained.
	//go:embed artifacts/chuid.tlv
	chuid []byte

	//go:embed artifacts/certificate.der
	certificate []byte

	//go:embed artifacts/public-key.tlv
	publicKey []byte

	artifacts = map[string]Artifact{
		CHUIDArtifact:       {ID: CHUIDArtifact, Format: PIV53, Data: chuid, Source: synthetic("emulator CHUID with fixed GUID and expiry")},
		CertificateArtifact: {ID: CertificateArtifact, Format: CertificateDER, Data: certificate, Source: synthetic("self-signed P-256 offline emulator fixture")},
		PublicKeyArtifact:   {ID: PublicKeyArtifact, Format: PIV53, Data: publicKey, Source: synthetic("7F49 template of the offline emulator fixture P-256 public key")},
	}
	pivAID        = []byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00}
	adminAID      = []byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00}
	otpAID        = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01}
	managementAID = []byte{0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}
	mainSlots     = [...]struct {
		slot   byte
		cert   string
		mirror string
	}{
		{0x9a, "5FC105", "FFF305"},
		{0x9c, "5FC10A", "FFF30A"},
		{0x9d, "5FC10B", "FFF30B"},
		{0x9e, "5FC101", "FFF301"},
	}
	profiles = map[string]Profile{
		FusionID:            safeNetProfile(false),
		SplitID:             safeNetProfile(true),
		NEOID:               neoProfile(),
		YubiKey4ID:          yubiKey4Profile(),
		QualifiedNEOID:      qualifiedNEOProfile(),
		QualifiedYubiKey4ID: qualifiedYubiKey4Profile(),
	}
	images = map[string]Image{
		"fusion-public@1": image("fusion-public@1", FusionID, "Shared SafeNet certificate and CHUID aliases with a certificate in slot 9C", map[string]CellSpec{
			"label":       {Format: Raw, Data: []byte("eToken Fusion NFC PIV")},
			"slot9c-cert": {ArtifactID: CertificateArtifact},
		}),
		"split-public@1": image("split-public@1", SplitID, "Independent public objects initialized with equal certificate bytes", map[string]CellSpec{
			"label":              {Format: Raw, Data: []byte("SafeNet eToken (synthetic)")},
			"chuid-mirror":       {ArtifactID: CHUIDArtifact},
			"slot9c-cert":        {ArtifactID: CertificateArtifact},
			"slot9c-cert-mirror": {ArtifactID: CertificateArtifact},
		}),
		"split-mirror-only@1": image("split-mirror-only@1", SplitID, "Standalone public key in the slot 9C mirror", map[string]CellSpec{
			"label":              {Format: Raw, Data: []byte("SafeNet eToken (synthetic)")},
			"chuid-mirror":       {ArtifactID: CHUIDArtifact},
			"slot9c-cert-mirror": {ArtifactID: PublicKeyArtifact},
		}),
		"neo-public@1": image("neo-public@1", NEOID, "YubiKey NEO with a certificate in slot 9C", map[string]CellSpec{
			"slot9c-cert": {ArtifactID: CertificateArtifact},
		}),
		"yubikey4-public@1": image("yubikey4-public@1", YubiKey4ID, "YubiKey 4 (4.2.8) with a synthetic certificate in slot 9C", map[string]CellSpec{
			"slot9c-cert": {ArtifactID: CertificateArtifact},
		}),
		"neo-public@2": image("neo-public@2", QualifiedNEOID, "Hardware-qualified YubiKey NEO with a synthetic certificate in slot 9C", map[string]CellSpec{
			"slot9c-cert": {ArtifactID: CertificateArtifact},
		}),
		"yubikey4-public@2": image("yubikey4-public@2", QualifiedYubiKey4ID, "Hardware-qualified YubiKey 4 (4.2.8) with a synthetic certificate in slot 9C", map[string]CellSpec{
			"slot9c-cert": {ArtifactID: CertificateArtifact},
		}),
	}
)

func synthetic(ref string) Source { return Source{"synthetic", ref} }
func assumed(ref string) Source   { return Source{"assumed", ref} }
func hardware(ref string) Source  { return Source{"hardware", ref} }

func commonProfile() Profile {
	return Profile{
		ATR:             []byte{0x3b, 0x07, 'P', 'I', 'V', '-', 'S', 'I', 'M'},
		MaxCommand:      16<<10 + 16,
		MaxResponse:     256,
		SelectMissingSW: 0x6a82,
		Applets:         []Applet{{Name: PIV, AID: pivAID, PartialLength: 9, ResetAuth: true, Source: assumed(specRef)}},
		Cells:           make(map[string]CellRule),
	}
}

func safeNetProfile(split bool) Profile {
	p := commonProfile()
	p.ID = FusionID
	p.Driver = FusionDriver
	p.ReaderName = "SafeNet eToken Fusion (emulated)"
	p.AdapterKey = "safenet"
	p.Extended = true
	p.Le = "ignore"
	p.PUTDataChaining = true
	p.UnselectedAdminSW = 0x6881
	p.ManagementRejectedSW = 0x6985
	p.Source = hardware(fusionDoc)
	p.PIN = RetryLimits{Min: 1, Max: 15, Default: 5, BlockedSW: 0x6983, Source: assumed(fusionDoc + "#reset-and-credential-hardware-checks")}
	p.PUK = p.PIN
	p.MGM = RetryLimits{Min: 1, Max: 16, Default: 16, BlockedSW: 0x6983, Source: assumed(fusionDoc + "#wrong-management-key-on-the-tested-fusion-piv")}
	p.Applets = append(p.Applets,
		Applet{Name: Admin, AID: adminAID, Channel: 1, Initial: !split, Source: assumed(specRef)},
		Applet{Name: Vendor, Channel: 2, AcceptEmpty: true, Source: assumed(specRef)},
	)
	if split {
		p.ID = SplitID
		p.ReaderName = "SafeNet eToken (synthetic)"
		p.Source = synthetic("unqualified SafeNet topology and explicit admin selection")
	}
	p.addPublicViews("5FC102", "FFF302", "chuid", split, false, hardware(fusionDoc+"#chuid-on-the-tested-device"))
	for _, slot := range mainSlots {
		source := assumed(fusionDoc + "#certificate-lifecycle-on-the-tested-device")
		if slot.slot == 0x9c {
			source = hardware(fusionDoc + "#certificate-lifecycle-on-the-tested-device")
		}
		p.addPublicViews(slot.cert, slot.mirror, fmt.Sprintf("slot%02x-cert", slot.slot), split, true, source)
	}
	for _, selector := range []string{"0D", "0E", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "1A", "1B", "1C", "1D", "1E", "1F", "20"} {
		p.addPublicViews("5FC1"+selector, "FFF3"+selector, "object-"+selector, split, true, assumed(fusionDoc))
	}
	for _, selector := range []string{"21", "22", "23", "27"} {
		p.addCell("mirror-"+selector, "FFF3"+selector, CellRule{Format: PIV53, WrapDER: true, MaxSize: 16 << 10}, 0x6a80, true, assumed(fusionDoc))
	}
	p.addCell("label", "5FFF12", CellRule{Format: Raw, MaxSize: 256}, 0x6a82, false, hardware(fusionDoc))
	p.Bindings = append(p.Bindings,
		Binding{Address: Address{hexBytes(adminAID), SafeNetMetadata, "FF8180"}, Kind: Computed, Property: "pin", Source: hardware(fusionDoc)},
		Binding{Address: Address{hexBytes(adminAID), SafeNetMetadata, "FF8181"}, Kind: Computed, Property: "puk", Source: hardware(fusionDoc)},
		Binding{Address: Address{hexBytes(adminAID), SafeNetMetadata, "FF840B"}, Kind: Computed, Property: "mgm", Source: hardware(fusionDoc)},
	)
	cccSource := hardware(fusionDoc + "#empty-public-objects-during-reset")
	if split {
		cccSource = p.Source
	}
	p.Absence = []AbsenceRule{{hexBytes(pivAID), PIVData, "5FC107", 3, 0x6a80, cccSource}}
	return p
}

func commonYubiKeyProfile(publicObjects Source) Profile {
	p := commonProfile()
	p.Driver = YubiKeyDriver
	p.AdapterKey = "yubikey"
	p.Le = "chunk61"
	p.YubiKeyMetadataSW = 0x6d00
	p.Applets[0].FCI = iso7816.EncodeTLV(0x61, iso7816.EncodeTLV(0x4f, pivAID))
	p.addCell("chuid", "5FC102", CellRule{Format: PIV53, MaxSize: 16 << 10}, 0x6a82, false, synthetic(specRef))
	for _, slot := range mainSlots {
		p.addCell(fmt.Sprintf("slot%02x-cert", slot.slot), slot.cert, CellRule{Format: PIV53, WrapDER: true, MaxSize: 16 << 10}, 0x6a82, false, publicObjects)
		p.addCell(fmt.Sprintf("slot%02x-key", slot.slot), fmt.Sprintf("5FFF%02X", slot.slot), CellRule{Format: PIV53, MaxSize: 16 << 10}, 0x6a82, false, publicObjects)
	}
	return p
}

func neoProfile() Profile {
	p := commonYubiKeyProfile(assumed(deviceInfoDoc))
	p.ID = NEOID
	p.ReaderName = "YubiKey NEO (emulated)"
	p.YubiKeySerialSW = 0x6d00
	p.YubiKeyPUKStatusSW = 0x6a88
	p.OTPSerial = true
	p.Source = Source{"report", deviceInfoDoc}
	p.Firmware = &Version{3, 4, 9}
	p.PIVVersion = &Version{1, 0, 4}
	p.PIN = RetryLimits{Min: 1, Max: 15, Default: 3, BlockedSW: 0x6983, Source: assumed(deviceInfoDoc)}
	p.Applets = append(p.Applets, Applet{Name: OTP, AID: otpAID, ResetAuth: true, Source: p.Source})
	return p
}

func yubiKey4Profile() Profile {
	p := commonYubiKeyProfile(assumed(yubiKey4Qualification))
	p.ID = YubiKey4ID
	p.ReaderName = "YubiKey 4 (emulated)"
	// F8 is a synthetic identity path using the same generated serial as READ CONFIG.
	p.YubiKeySerialSW = iso7816.SwSuccess
	p.YubiKeyPUKStatusSW = 0x6a80
	p.Source = hardware(yubiKey4Qualification)
	p.Firmware = &Version{4, 2, 8}
	p.PIVVersion = &Version{4, 2, 8}
	p.PIN = RetryLimits{
		Min: 1, Max: 15, Default: 3, BlockedSW: 0x6983,
		Source: assumed("docs/emulator.md#yubikey-4-credential-refusals"), BlockOnLastFailure: true,
	}
	p.PUK = p.PIN
	p.Applets = append(p.Applets, Applet{
		Name: Management, AID: managementAID, ResetAuth: true,
		FCI:    []byte("Simulated YubiKey Select 4.2.8"),
		Source: Source{"derived", deviceInfoDoc},
	})
	return p
}

func qualifiedNEOProfile() Profile {
	p := neoProfile()
	p.ID = QualifiedNEOID
	p.Le = "ignore"
	p.MaxResponse = 253
	p.PIN.BlockOnLastFailure = true
	p.PIN.Source = hardware(legacyYubiKeyQualification)
	p.PUK = p.PIN
	p.Applets = p.Applets[:1]
	return qualifyLegacyYubiKey(p)
}

func qualifiedYubiKey4Profile() Profile {
	p := yubiKey4Profile()
	p.ID = QualifiedYubiKey4ID
	p.MaxResponse = 254
	p.MaxContinuationResponse = 255
	p.SaturateResponseHint = true
	p.YubiKeyUSBMask = 0x3f
	p.PIN.Source = hardware(legacyYubiKeyQualification)
	p.PUK.Source = p.PIN.Source
	return qualifyLegacyYubiKey(p)
}

func qualifyLegacyYubiKey(p Profile) Profile {
	p.Source = hardware(legacyYubiKeyQualification)
	p.PINStatusAlwaysCounter = true
	p.YubiKeyOCCMetadataSW = 0x6d00
	p.YubiKeySerialSW = 0x6d00
	p.OTPSerial = true
	// The two AIDs in the physical FCI are the RID and PIX of the PIV AID.
	p.Applets[0].FCI = iso7816.EncodeTLV(0x61, append(
		iso7816.EncodeTLV(0x4f, pivAID[5:]),
		iso7816.EncodeTLV(0x79, iso7816.EncodeTLV(0x4f, pivAID[:5]))...,
	))
	p.Applets[0].Source = p.Source
	// Match the observed ten-byte shape and firmware prefix with synthetic OTP status.
	otpFCI := make([]byte, 10)
	copy(otpFCI, p.Firmware[:])
	p.Applets = append(p.Applets, Applet{Name: OTP, AID: otpAID, ResetAuth: true, FCI: otpFCI, Source: Source{"derived", legacyYubiKeyQualification}})
	return p
}

func (p *Profile) addPublicViews(standard, mirror, name string, split, wrapDER bool, source Source) {
	if split {
		source = p.Source
	}
	rule := CellRule{Format: PIV53, WrapDER: wrapDER, MaxSize: 16 << 10}
	p.addCell(name, standard, rule, 0x6a80, true, source)
	if split {
		name += "-mirror"
		p.addCell(name, mirror, rule, 0x6a80, true, source)
		return
	}
	p.Bindings = append(p.Bindings, Binding{
		Address: Address{hexBytes(pivAID), PIVData, mirror},
		Cell:    name, Kind: PIV53, AbsentSW: 0x6a80,
		WriteMGM: true, ClearEmpty: true, Source: source,
	})
}

func (p *Profile) addCell(name, selector string, rule CellRule, absentSW uint16, write bool, source Source) {
	p.Cells[name] = rule
	p.Bindings = append(p.Bindings, Binding{
		Address: Address{hexBytes(pivAID), PIVData, selector},
		Cell:    name, Kind: rule.Format, AbsentSW: absentSW,
		WriteMGM: write, ClearEmpty: write, Source: source,
	})
}

type Image struct {
	Spec        Spec
	Description string
}

func image(id, profileID, description string, cells map[string]CellSpec) Image {
	cells["chuid"] = CellSpec{ArtifactID: CHUIDArtifact}
	return Image{Spec: Spec{ID: id, ProfileID: profileID, Cells: cells}, Description: description}
}

func SupportedDriver(driver string) bool {
	return driver == FusionDriver || driver == YubiKeyDriver
}

func ProfileIDs() []string { return slices.Sorted(maps.Keys(profiles)) }
func ImageIDs() []string   { return slices.Sorted(maps.Keys(images)) }

func Lookup(id string) (Profile, bool) {
	p, ok := profiles[id]
	return p.Clone(), ok
}

func LookupImage(id string) (Image, bool) {
	i, ok := images[id]
	i.Spec.Cells = maps.Clone(i.Spec.Cells)
	for key, cell := range i.Spec.Cells {
		cell.Data = bytes.Clone(cell.Data)
		i.Spec.Cells[key] = cell
	}
	return i, ok
}

func LookupArtifact(id string) (Artifact, bool) {
	a, ok := artifacts[id]
	a.Data = bytes.Clone(a.Data)
	return a, ok
}

func hexBytes(data []byte) string { return fmt.Sprintf("%X", data) }
