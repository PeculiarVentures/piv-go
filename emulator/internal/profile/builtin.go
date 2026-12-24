package profile

import (
	"bytes"
	_ "embed"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	FusionID                      = "fusion-lab@1"
	SplitID                       = "safenet-split-lab@1"
	NEOID                         = "neo-lab@1"
	YubiKey4ID                    = "yubikey4-4-2-8@1"
	QualifiedNEOID                = "neo-lab@2"
	QualifiedYubiKey4ID           = "yubikey4-4-2-8@2"
	NEOCryptoID                   = "neo-lab@3"
	YubiKey4CryptoID              = "yubikey4-4-2-8@3"
	YubiKey5C543ID                = "yubikey5c-nfc-5-4-3@1"
	YubiKey5C543P256ID            = "yubikey5c-nfc-5-4-3@2"
	YubiKey5C543CryptoID          = "yubikey5c-nfc-5-4-3@3"
	QualifiedNEOCryptoID          = "neo-lab@4"
	QualifiedYubiKey4CryptoID     = "yubikey4-4-2-8@4"
	QualifiedYubiKey5C543CryptoID = "yubikey5c-nfc-5-4-3@4"
	YubiKey5C573CryptoID          = "yubikey5c-nfc-5-7-3@2"
	YubiKey5C573ID                = "yubikey5c-nfc-5-7-3@1"
	YubiKey5C574CryptoID          = "yubikey5c-nfc-5-7-4@1"
	QualifiedYubiKey5C574CryptoID = "yubikey5c-nfc-5-7-4@2"

	CHUIDArtifact       = "chuid-synthetic@1"
	CertificateArtifact = "certificate-synthetic@1"
	PublicKeyArtifact   = "public-key-synthetic@1"

	specRef                    = "docs/emulator.md#modeled-apdus"
	fusionDoc                  = "docs/safenet-fusion.md"
	deviceInfoDoc              = "docs/architecture.md#device-information-qualification"
	yubiKey4Qualification      = "docs/releases/v0.9.0.md#qualification"
	legacyYubiKeyQualification = "docs/emulator.md#hardware-qualified-yubikey-profiles"
	yubiKeyCryptoQualification = "docs/emulator.md#hardware-qualified-yubikey-crypto"
	yubiKey574Qualification    = "docs/emulator.md#hardware-qualified-yubikey-574"
	yubiKey574CapabilityMask   = 0x033f
	yubiKeyManagerPIV          = "https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/piv.py"
	yubiKeyCredentialRules     = "https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html"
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
		FusionID:                      safeNetProfile(false),
		SplitID:                       safeNetProfile(true),
		NEOID:                         neoProfile(),
		YubiKey4ID:                    yubiKey4Profile(),
		QualifiedNEOID:                qualifiedNEOProfile(),
		QualifiedYubiKey4ID:           qualifiedYubiKey4Profile(),
		NEOCryptoID:                   neoCryptoProfile(),
		YubiKey4CryptoID:              yubiKey4CryptoProfile(),
		YubiKey5C543ID:                yubiKey5CProfile(YubiKey5C543ID, Version{5, 4, 3}),
		YubiKey5C543P256ID:            yubiKey5C543P256Profile(),
		YubiKey5C543CryptoID:          yubiKey5CCryptoProfile(YubiKey5C543CryptoID, Version{5, 4, 3}),
		QualifiedNEOCryptoID:          qualifiedNEOCryptoProfile(),
		QualifiedYubiKey4CryptoID:     qualifiedYubiKey4CryptoProfile(),
		QualifiedYubiKey5C543CryptoID: qualifiedYubiKey5C543CryptoProfile(),
		YubiKey5C573CryptoID:          yubiKey5CCryptoProfile(YubiKey5C573CryptoID, Version{5, 7, 3}),
		YubiKey5C573ID:                yubiKey5CProfile(YubiKey5C573ID, Version{5, 7, 3}),
		YubiKey5C574CryptoID:          yubiKey5C574CryptoProfile(),
		QualifiedYubiKey5C574CryptoID: qualifiedYubiKey5C574CryptoProfile(),
	}
	images = map[string]Image{
		"fusion-public@1": {
			Spec: Spec{ID: "fusion-public@1", ProfileID: FusionID, Cells: map[string]CellSpec{
				"label": {Format: Raw, Data: fusionLabel()},
			}},
			Description: "SafeNet eToken Fusion with empty CHUID and certificate containers",
		},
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
		"neo-crypto@1":      image("neo-crypto@1", NEOCryptoID, "YubiKey NEO (3.4.9) with synthetic RSA and ECDSA signing keys and certificates", nil),
		"neo-crypto@2":      image("neo-crypto@2", QualifiedNEOCryptoID, "Hardware-qualified YubiKey NEO (3.4.9) with signing, key agreement and key and certificate lifecycle", nil),
		"yubikey4-crypto@1": image("yubikey4-crypto@1", YubiKey4CryptoID, "YubiKey 4 (4.2.8) with synthetic RSA and ECDSA signing keys and certificates", nil),
		"yubikey4-crypto@2": image("yubikey4-crypto@2", QualifiedYubiKey4CryptoID, "Hardware-qualified YubiKey 4 (4.2.8) with signing, key agreement and key and certificate lifecycle", nil),
		"yubikey5c-nfc-5-4-3-public@1": image("yubikey5c-nfc-5-4-3-public@1", YubiKey5C543ID, "Modeled YubiKey 5C NFC (5.4.3) with a synthetic certificate in slot 9C", map[string]CellSpec{
			"slot9c-cert": {ArtifactID: CertificateArtifact},
		}),
		"yubikey5c-nfc-5-4-3-crypto@1": image("yubikey5c-nfc-5-4-3-crypto@1", YubiKey5C543P256ID, "Modeled YubiKey 5C NFC (5.4.3) with P-256 signing and initially empty key and certificate slots", make(map[string]CellSpec)),
		"yubikey5c-nfc-5-4-3-crypto@2": image("yubikey5c-nfc-5-4-3-crypto@2", YubiKey5C543CryptoID, "Modeled YubiKey 5C NFC (5.4.3) with RSA and ECDSA signing", nil),
		"yubikey5c-nfc-5-4-3-crypto@3": image("yubikey5c-nfc-5-4-3-crypto@3", QualifiedYubiKey5C543CryptoID, "Hardware-qualified YubiKey 5C NFC (5.4.3) with signing, key agreement and key and certificate lifecycle", nil),
		"yubikey5c-nfc-5-7-3-crypto@1": image("yubikey5c-nfc-5-7-3-crypto@1", YubiKey5C573CryptoID, "Modeled YubiKey 5C NFC (5.7.3) with RSA, ECDSA, and Ed25519 signing", nil),
		"yubikey5c-nfc-5-7-3-public@1": image("yubikey5c-nfc-5-7-3-public@1", YubiKey5C573ID, "Modeled YubiKey 5C NFC (5.7.3) with a synthetic certificate in slot 9C", map[string]CellSpec{
			"slot9c-cert": {ArtifactID: CertificateArtifact},
		}),
		"yubikey5c-nfc-5-7-4-crypto@1": image("yubikey5c-nfc-5-7-4-crypto@1", YubiKey5C574CryptoID, "YubiKey 5C NFC (5.7.4) with hardware-checked Management pagination and slot 95 key generation, metadata and deletion", nil),
		"yubikey5c-nfc-5-7-4-crypto@2": image("yubikey5c-nfc-5-7-4-crypto@2", QualifiedYubiKey5C574CryptoID, "YubiKey 5C NFC (5.7.4) with hardware-checked signing, X25519 key agreement and slot 95 key import", nil),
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
		Applet{Name: Admin, AID: adminAID, Channel: 1, Source: assumed(specRef)},
		Applet{Name: Vendor, Channel: 2, AcceptEmpty: true, Source: assumed(specRef)},
	)
	if split {
		p.ID = SplitID
		p.ReaderName = "SafeNet eToken (synthetic)"
		p.Source = synthetic("unqualified SafeNet topology and explicit admin selection")
	} else {
		p.FusionQualifiedReads = true
		p.FusionLifecycle = true
		p.FusionCrypto = true
		// FCI returned by the Fusion PIV applet on SELECT.
		p.Applets[0].FCI = []byte{
			0x61, 0x11, 0x4f, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
			0x79, 0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08,
		}
	}
	p.addPublicViews("5FC102", "FFF302", "chuid", split, false, hardware(fusionDoc+"#chuid-on-the-tested-device"))
	for _, slot := range mainSlots {
		source := assumed(fusionDoc + "#certificate-lifecycle-on-the-tested-device")
		if slot.slot == 0x9c {
			source = hardware(fusionDoc + "#certificate-lifecycle-on-the-tested-device")
		}
		p.addPublicViews(slot.cert, slot.mirror, fmt.Sprintf("slot%02x-cert", slot.slot), split, true, source)
	}
	mirrorOnly := []string{"0D", "22", "23"}
	if split {
		for _, selector := range []string{"0D", "0E", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "1A", "1B", "1C", "1D", "1E", "1F", "20"} {
			p.addPublicViews("5FC1"+selector, "FFF3"+selector, "object-"+selector, true, true, assumed(fusionDoc))
		}
		mirrorOnly = []string{"21", "22", "23", "27"}
	} else {
		first, _ := piv.ObjectIDForSlot(0x82)
		last, _ := piv.ObjectIDForSlot(0x95)
		for _, mirror := range FusionMirrors() {
			if mirror.Object >= first && mirror.Object <= last {
				p.addPublicViews(
					fmt.Sprintf("%06X", mirror.Object), fmt.Sprintf("FFF3%02X", mirror.Selector),
					fmt.Sprintf("object-%02X", byte(mirror.Object)), false, true, assumed(fusionDoc),
				)
			}
		}
	}
	for _, selector := range mirrorOnly {
		absentSW, source := uint16(0x6a80), assumed(fusionDoc)
		if !split && selector == "23" {
			absentSW, source = 0x6a82, hardware(fusionDoc)
		}
		p.addCell("mirror-"+selector, "FFF3"+selector, CellRule{Format: PIV53, WrapDER: true, MaxSize: 16 << 10}, absentSW, true, source)
	}
	p.addCell("label", "5FFF12", CellRule{Format: Raw, MaxSize: 256}, 0x6a82, false, hardware(fusionDoc))
	if !split {
		p.Bindings = append(p.Bindings,
			Binding{Address: Address{hexBytes(pivAID), PIVData, "FFF355"}, Cell: "label", Kind: Raw, AbsentSW: 0x6a82, Source: hardware(fusionDoc)},
			Binding{Address: Address{hexBytes(pivAID), PIVData, "FFF356"}, Kind: Computed, Property: "serial", Source: hardware(fusionDoc)},
		)
	}
	p.Bindings = append(p.Bindings,
		Binding{Address: Address{hexBytes(adminAID), SafeNetMetadata, "FF8180"}, Kind: Computed, Property: "pin", Source: hardware(fusionDoc)},
		Binding{Address: Address{hexBytes(adminAID), SafeNetMetadata, "FF8181"}, Kind: Computed, Property: "puk", Source: hardware(fusionDoc)},
		Binding{Address: Address{hexBytes(adminAID), SafeNetMetadata, "FF840B"}, Kind: Computed, Property: "mgm", Source: hardware(fusionDoc)},
	)
	if split {
		p.Absence = []AbsenceRule{{hexBytes(pivAID), PIVData, "5FC107", 3, 0x6a80, p.Source}}
	} else {
		p.addFusionPublicAbsences()
	}
	return p
}

func commonYubiKeyProfile(publicObjects Source, writable bool) Profile {
	p := commonProfile()
	p.Driver = YubiKeyDriver
	p.AdapterKey = "yubikey"
	p.Le = "chunk61"
	p.YubiKeyMetadataSW = 0x6d00
	p.Applets[0].FCI = iso7816.EncodeTLV(0x61, iso7816.EncodeTLV(0x4f, pivAID))
	p.addCell("chuid", "5FC102", CellRule{Format: PIV53, MaxSize: 16 << 10}, 0x6a82, writable, synthetic(specRef))
	for _, slot := range mainSlots {
		p.addYubiKeySlot(slot.slot, slot.cert, writable, publicObjects)
	}
	return p
}

func (p *Profile) addYubiKeySlot(slot byte, cert string, writable bool, source Source) {
	p.addYubiKeyCertificate(slot, cert, writable, source)
	p.addCell(fmt.Sprintf("slot%02x-key", slot), fmt.Sprintf("5FFF%02X", slot), CellRule{Format: PIV53, MaxSize: 16 << 10}, 0x6a82, writable, source)
}

func (p *Profile) addYubiKeyCertificate(slot byte, cert string, writable bool, source Source) {
	p.addCell(fmt.Sprintf("slot%02x-cert", slot), cert, CellRule{Format: PIV53, WrapDER: true, MaxSize: 16 << 10}, 0x6a82, writable, source)
}

func neoProfile() Profile {
	p := commonYubiKeyProfile(assumed(deviceInfoDoc), false)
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
	p := commonYubiKeyProfile(assumed(yubiKey4Qualification), false)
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
	p.Applets[0].FCI = yubiKeyPIVFCI()
	p.Applets[0].Source = p.Source
	// Match the observed ten-byte shape and firmware prefix with synthetic OTP status.
	p.Applets = append(p.Applets, yubiKeyOTPApplet(*p.Firmware, 10, Source{"derived", legacyYubiKeyQualification}))
	return p
}

func neoCryptoProfile() Profile {
	return legacyYubiKeyCryptoProfile(qualifiedNEOProfile(), NEOCryptoID, map[byte]byte{
		byte(piv.SlotAuthentication): piv.AlgECCP256,
		byte(piv.SlotSignature):      piv.AlgRSA2048,
		byte(piv.SlotKeyManagement):  piv.AlgRSA1024,
	})
}

func yubiKey4CryptoProfile() Profile {
	return legacyYubiKeyCryptoProfile(qualifiedYubiKey4Profile(), YubiKey4CryptoID, map[byte]byte{
		byte(piv.SlotAuthentication): piv.AlgECCP256,
		byte(piv.SlotSignature):      piv.AlgRSA2048,
		byte(piv.SlotKeyManagement):  piv.AlgECCP384,
		byte(piv.SlotCardAuth):       piv.AlgRSA1024,
	})
}

func legacyYubiKeyCryptoProfile(p Profile, id string, keys map[byte]byte) Profile {
	p.ID = id
	p.Source = Source{"derived", "docs/signing-qualification.md#additional-slot-checks-2026-11-13"}
	p.InitialSigningKeys = keys
	p.SigningAlgorithms = slices.Sorted(maps.Values(keys))
	return p
}

func qualifiedNEOCryptoProfile() Profile {
	p := qualifyLegacyYubiKeyCrypto(neoCryptoProfile(), QualifiedNEOCryptoID)
	p.PreservePINOnSelect = true
	return p
}

func qualifiedYubiKey4CryptoProfile() Profile {
	p := qualifyLegacyYubiKeyCrypto(yubiKey4CryptoProfile(), QualifiedYubiKey4CryptoID)
	p.RSA2048FirstResponseChunks = []int{255, 5, 16, 160, 105, 95}
	for slot := byte(0x82); piv.IsRetiredSlot(piv.Slot(slot)); slot++ {
		cert := piv.ObjectCertRetiredKeyMgmtBase + uint(slot-0x82)
		p.addYubiKeyCertificate(slot, fmt.Sprintf("%X", cert), true, p.Source)
	}
	return p
}

func qualifyLegacyYubiKeyCrypto(p Profile, id string) Profile {
	p.ID = id
	p.Source = hardware(yubiKeyCryptoQualification)
	p.YubiKeyQualifiedCrypto = true
	p.YubiKeyAlgorithms = slices.Clone(p.SigningAlgorithms)
	p.YubiKeyManagementAlgorithm = piv.Alg3DES
	p.PUTDataChaining = true
	p.Bindings = slices.DeleteFunc(p.Bindings, func(b Binding) bool {
		if !strings.HasPrefix(b.Address.Selector, "5FFF") {
			return false
		}
		delete(p.Cells, b.Cell)
		return true
	})
	for i := range p.Bindings {
		b := &p.Bindings[i]
		if p.Cells[b.Cell].WrapDER {
			b.WriteMGM, b.ClearEmpty, b.Source = true, true, p.Source
		}
	}
	// Legacy public-key storage uses the certificate object when the SDK's
	// standalone tag is unavailable.
	p.Absence = append(p.Absence, AbsenceRule{hexBytes(pivAID), PIVData, "5FFF", 3, 0x6a80,
		Source{"derived", yubiKeyCryptoQualification}})
	return p
}

func yubiKey5CProfile(id string, firmware Version) Profile {
	source := Source{"derived", yubiKeyManagerPIV}
	p := commonYubiKeyProfile(source, true)
	p.ID = id
	p.ReaderName = "YubiKey 5C NFC (emulated)"
	p.Firmware = &firmware
	p.PIVVersion = &firmware
	p.Source = source
	p.Extended = true
	p.PUTDataChaining = true
	p.YubiKeySerialSW = iso7816.SwSuccess
	p.YubiKeyMetadataSW = 0x6a88
	p.YubiKeyOCCMetadataSW = 0x6a88
	p.YubiKeyPUKStatusSW = 0x6a80
	p.OTPSerial = true
	p.PIN = RetryLimits{
		Min: 1, Max: 255, Default: 3, BlockedSW: 0x6983,
		Source: Source{"derived", yubiKeyCredentialRules}, BlockOnLastFailure: true,
		ReferenceFormat: referenceASCII6To8,
	}
	p.PUK = p.PIN
	if firmware[1] < 7 {
		p.PUK.ReferenceFormat = referenceBytes6To8
	}
	p.YubiKeyAlgorithms = []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384}
	p.YubiKeyManagementAlgorithm = piv.Alg3DES
	if firmware[1] >= 7 {
		p.YubiKeyAlgorithms = append(p.YubiKeyAlgorithms, piv.AlgRSA3072, piv.AlgRSA4096, piv.AlgEd25519, piv.AlgX25519)
		p.YubiKeyDeleteKey = true
		p.YubiKeyManagementAlgorithm = piv.AlgAES192
	}
	p.Applets[0].FCI = yubiKeyPIVFCI()
	p.Applets[0].Source = source
	p.Applets = append(p.Applets, yubiKeyOTPApplet(firmware, 6, source), Applet{
		Name: Management, AID: managementAID, ResetAuth: true, Source: source,
		FCI: []byte(fmt.Sprintf("Simulated YubiKey 5C NFC %d.%d.%d", firmware[0], firmware[1], firmware[2])),
	})
	for slot := byte(0x82); piv.IsRetiredSlot(piv.Slot(slot)); slot++ {
		cert := piv.ObjectCertRetiredKeyMgmtBase + uint(slot-0x82)
		p.addYubiKeySlot(slot, fmt.Sprintf("%X", cert), true, source)
	}
	return p
}

func yubiKey5C543P256Profile() Profile {
	p := yubiKey5CProfile(YubiKey5C543P256ID, Version{5, 4, 3})
	p.SigningAlgorithms = []byte{piv.AlgECCP256}
	p.Source = Source{"derived", "https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/auth-sign.html"}
	return p
}

func yubiKey5CCryptoProfile(id string, firmware Version) Profile {
	p := yubiKey5CProfile(id, firmware)
	for _, algorithm := range p.YubiKeyAlgorithms {
		if algorithm != piv.AlgX25519 {
			p.SigningAlgorithms = append(p.SigningAlgorithms, algorithm)
		}
	}
	p.Source = Source{"derived", "https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/auth-sign.html"}
	return p
}

func qualifiedYubiKey5C543CryptoProfile() Profile {
	p := yubiKey5CCryptoProfile(QualifiedYubiKey5C543CryptoID, Version{5, 4, 3})
	p.Source = hardware(yubiKeyCryptoQualification)
	p.YubiKeyQualifiedCrypto = true
	p.RSA2048FirstResponseChunks = []int{255, 3, 49, 241, 45, 164}
	return p
}

func yubiKey5C574CryptoProfile() Profile {
	p := yubiKey5CCryptoProfile(YubiKey5C574CryptoID, Version{5, 7, 4})
	p.Source = hardware(yubiKey574Qualification)
	p.YubiKeyPagedConfigMask = yubiKey574CapabilityMask
	return p
}

func qualifiedYubiKey5C574CryptoProfile() Profile {
	p := yubiKey5C574CryptoProfile()
	p.ID = QualifiedYubiKey5C574CryptoID
	p.YubiKeyX25519Agreement = true
	p.YubiKeyImportAlgorithms = []byte{piv.AlgECCP256, piv.AlgEd25519, piv.AlgX25519, piv.AlgRSA3072, piv.AlgRSA4096}
	return p
}

func yubiKeyPIVFCI() []byte {
	// The two AIDs in the physical FCI are the PIX and RID of the PIV AID.
	return iso7816.EncodeTLV(0x61, append(
		iso7816.EncodeTLV(0x4f, pivAID[5:]),
		iso7816.EncodeTLV(0x79, iso7816.EncodeTLV(0x4f, pivAID[:5]))...,
	))
}

func yubiKeyOTPApplet(firmware Version, statusBytes int, source Source) Applet {
	fci := make([]byte, statusBytes)
	copy(fci, firmware[:])
	return Applet{Name: OTP, AID: otpAID, ResetAuth: true, FCI: fci, Source: source}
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
	if cells == nil {
		cells = make(map[string]CellSpec)
	}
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
