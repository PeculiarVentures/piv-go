package profile

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	FusionID     = "safenet-fusion-4.00"
	NEOID        = "yubikey-neo-3.4.9"
	YubiKey4ID   = "yubikey-4-4.2.8"
	YubiKey543ID = "yubikey-5c-nfc-5.4.3"
	YubiKey573ID = "yubikey-5c-nfc-5.7.3"
	YubiKey574ID = "yubikey-5c-nfc-5.7.4"

	specRef                    = "docs/emulator.md#modeled-apdus"
	fusionDoc                  = "docs/safenet-fusion.md"
	deviceInfoDoc              = "docs/architecture.md#device-information-qualification"
	legacyYubiKeyQualification = "docs/emulator.md#hardware-qualified-yubikey-profiles"
	yubiKeyCryptoQualification = "docs/emulator.md#hardware-qualified-yubikey-crypto"
	yubiKey574Qualification    = "docs/emulator.md#hardware-qualified-yubikey-574"
	yubiKey574CapabilityMask   = 0x033f
	yubiKeyManagerPIV          = "https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/piv.py"
	yubiKeyCredentialRules     = "https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html"
)

var (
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
		FusionID:     fusionProfile(),
		NEOID:        neoProfile(),
		YubiKey4ID:   yubiKey4Profile(),
		YubiKey543ID: yubiKey543Profile(),
		YubiKey573ID: yubiKey5CCryptoProfile(YubiKey573ID, Version{5, 7, 3}),
		YubiKey574ID: yubiKey574Profile(),
	}
)

func init() {
	for id, p := range profiles {
		if err := validateDefinition(p); err != nil {
			panic(fmt.Sprintf("invalid simulator model %s: %v", id, err))
		}
	}
}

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
		Evidence: []Evidence{
			{"synthetic", "docs/emulator.md#create-a-test-card", "ATR, generated serial and test credential fixtures"},
		},
	}
}

func fusionProfile() Profile {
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
	p.Evidence = append(p.Evidence,
		Evidence{"hardware", fusionDoc, "v4.00 admin applet, observed public reads and credential exchanges"},
		Evidence{"hardware", fusionDoc + "#vendor-key-import-and-deletion", "Component-wise import, container clears and retained key behavior"},
		Evidence{"derived", fusionDoc + "#retired-slot-certificates", "Retired slots share the standard certificate and mirror cell. Physical aliasing in these slots is unverified"},
		Evidence{"hardware", fusionDoc + "#hardware-qualification-matrix", "Authenticated RSA-1024 generation in empty slot 9A replies 6A80"},
		Evidence{"derived", fusionDoc + "#hardware-qualification-matrix", "The 9A RSA-1024 refusal extends to the other primary slots and preserves already populated slots"},
		Evidence{"hardware", fusionDoc + "#p-384-key-generation", "P-384 generation without parameters in empty 9A replies 6A80 and leaves incomplete key state"},
		Evidence{"derived", fusionDoc + "#p-384-key-generation", "The P-384 parameter requirement applies to all primary slots"},
		Evidence{"hardware", fusionDoc + "#rsa-private-operation-transport", "One extended RSA-3072 signing APDU in 83 loses its response. Short chained signing succeeds"},
		Evidence{"derived", fusionDoc + "#rsa-private-operation-transport", "Extended RSA-3072 response loss applies to the other modeled slots by extrapolation from 83"},
		Evidence{"synthetic", fusionDoc + "#hardware-qualification-matrix", "RSA-2048 generation succeeds by default in the simulator. Three physical attempts lost their replies, with no functioning key confirmed"},
		Evidence{"synthetic", fusionDoc + "#management-key-retry-status-and-rotation", "A management key write with an unsupported length returns 6A80 in the simulator. The physical failure mode is unresolved"},
	)
	p.PIN = RetryLimits{Min: 1, Max: 15, Default: 5, BlockedSW: 0x6983, Source: assumed(fusionDoc + "#reset-and-credential-hardware-checks")}
	p.PUK = p.PIN
	p.MGM = RetryLimits{Min: 1, Max: 16, Default: 16, BlockedSW: 0x6983, Source: assumed(fusionDoc + "#wrong-management-key-on-the-tested-fusion-piv")}
	p.Applets = append(p.Applets,
		Applet{Name: Admin, AID: adminAID, Channel: 1, Source: assumed(specRef)},
		Applet{Name: Vendor, Channel: 2, AcceptEmpty: true, Source: assumed(specRef)},
	)
	p.FusionQualifiedReads = true
	p.FusionLifecycle = true
	p.FusionCrypto = true
	// FCI returned by the Fusion PIV applet on SELECT.
	p.Applets[0].FCI = []byte{
		0x61, 0x11, 0x4f, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
		0x79, 0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08,
	}
	p.addPublicViews("5FC102", "FFF302", "chuid", false, hardware(fusionDoc+"#chuid-on-the-tested-device"))
	for _, slot := range mainSlots {
		source := assumed(fusionDoc + "#certificate-lifecycle-on-the-tested-device")
		if slot.slot == 0x9c {
			source = hardware(fusionDoc + "#certificate-lifecycle-on-the-tested-device")
		}
		p.addPublicViews(slot.cert, slot.mirror, fmt.Sprintf("slot%02x-cert", slot.slot), true, source)
	}
	first, _ := piv.ObjectIDForSlot(0x82)
	last, _ := piv.ObjectIDForSlot(0x95)
	for _, mirror := range FusionMirrors() {
		if mirror.Object >= first && mirror.Object <= last {
			p.addPublicViews(
				fmt.Sprintf("%06X", mirror.Object), fmt.Sprintf("FFF3%02X", mirror.Selector),
				fmt.Sprintf("object-%02X", byte(mirror.Object)), true, assumed(fusionDoc),
			)
		}
	}
	mirrorOnly := []string{"0D", "22", "23"}
	for _, selector := range mirrorOnly {
		absentSW, source := uint16(0x6a80), assumed(fusionDoc)
		if selector == "23" {
			absentSW, source = 0x6a82, hardware(fusionDoc)
		}
		p.addCell("mirror-"+selector, "FFF3"+selector, CellRule{Format: PIV53, WrapDER: true, MaxSize: 16 << 10}, absentSW, true, source)
	}
	p.addCell("label", "5FFF12", CellRule{Format: Raw, MaxSize: 256}, 0x6a82, false, hardware(fusionDoc))
	p.Bindings = append(p.Bindings,
		Binding{Address: Address{hexBytes(pivAID), PIVData, "FFF355"}, Cell: "label", Kind: Raw, AbsentSW: 0x6a82, Source: hardware(fusionDoc)},
		Binding{Address: Address{hexBytes(pivAID), PIVData, "FFF356"}, Kind: Computed, Property: "serial", Source: hardware(fusionDoc)},
	)
	p.Bindings = append(p.Bindings,
		Binding{Address: Address{hexBytes(adminAID), SafeNetMetadata, "FF8180"}, Kind: Computed, Property: "pin", Source: hardware(fusionDoc)},
		Binding{Address: Address{hexBytes(adminAID), SafeNetMetadata, "FF8181"}, Kind: Computed, Property: "puk", Source: hardware(fusionDoc)},
		Binding{Address: Address{hexBytes(adminAID), SafeNetMetadata, "FF840B"}, Kind: Computed, Property: "mgm", Source: hardware(fusionDoc)},
	)
	p.addFusionPublicAbsences()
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
	p := commonYubiKeyProfile(hardware(yubiKeyCryptoQualification), false)
	p.ID = NEOID
	p.ReaderName = "YubiKey NEO (emulated)"
	p.YubiKeyPUKStatusSW = 0x6a88
	p.Firmware = &Version{3, 4, 9}
	p.PIVVersion = &Version{1, 0, 4}
	p.Le = "ignore"
	p.MaxResponse = 253
	p.PIN = RetryLimits{
		Min: 1, Max: 15, Default: 3, BlockedSW: 0x6983,
		Source: hardware(legacyYubiKeyQualification), BlockOnLastFailure: true,
	}
	p.PUK = p.PIN
	p.PreservePINOnSelect = true
	p.Evidence = append(p.Evidence,
		Evidence{"hardware", yubiKeyCryptoQualification, "PIN Once authorization survives repeated PIV SELECT and a PIV to OTP round trip"},
	)
	return legacyYubiKeyCrypto(p, []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256})
}

func yubiKey4Profile() Profile {
	p := commonYubiKeyProfile(hardware(yubiKeyCryptoQualification), false)
	p.ID = YubiKey4ID
	p.ReaderName = "YubiKey 4 (emulated)"
	p.YubiKeyPUKStatusSW = 0x6a80
	p.Firmware = &Version{4, 2, 8}
	p.PIVVersion = &Version{4, 2, 8}
	p.MaxResponse = 254
	p.MaxContinuationResponse = 255
	p.SaturateResponseHint = true
	p.YubiKeyUSBMask = 0x3f
	p.PIN = RetryLimits{
		Min: 1, Max: 15, Default: 3, BlockedSW: 0x6983,
		Source: hardware(legacyYubiKeyQualification), BlockOnLastFailure: true,
	}
	p.PUK = p.PIN
	p.Applets = append(p.Applets, Applet{
		Name: Management, AID: managementAID, ResetAuth: true,
		FCI:    []byte("Simulated YubiKey Select 4.2.8"),
		Source: Source{"derived", deviceInfoDoc},
	})
	p.RSA2048FirstResponseChunks = []int{255, 5, 16, 160, 105, 95}
	p.Evidence = append(p.Evidence,
		Evidence{"hardware", deviceInfoDoc, "4.2.8 Management SELECT response length and firmware suffix, READ CONFIG fields and USB capability masks"},
		Evidence{"synthetic", deviceInfoDoc, "Management SELECT text before the firmware suffix"},
		Evidence{"hardware", yubiKeyCryptoQualification, "P-384 agreement and observed RSA-2048 response fragment sizes"},
		Evidence{"synthetic", yubiKeyCryptoQualification, "Reproducible cycling through observed RSA-2048 first-fragment sizes"},
	)
	p = legacyYubiKeyCrypto(p, []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384})
	for slot := byte(0x82); piv.IsRetiredSlot(piv.Slot(slot)); slot++ {
		cert := piv.ObjectCertRetiredKeyMgmtBase + uint(slot-0x82)
		p.addYubiKeyCertificate(slot, fmt.Sprintf("%X", cert), true, p.Source)
	}
	return p
}

func legacyYubiKeyCrypto(p Profile, algorithms []byte) Profile {
	p.Source = hardware(yubiKeyCryptoQualification)
	p.Evidence = append(p.Evidence,
		Evidence{"hardware", legacyYubiKeyQualification, "PIV and OTP selection and serial fallback, passive PIN, failed credential attempts, and certificate response framing"},
		Evidence{"hardware", yubiKeyCryptoQualification, "P-256 signing, key agreement, import and certificate lifecycle on the qualified legacy card"},
		Evidence{"synthetic", legacyYubiKeyQualification, "Opaque trailing bytes in the measured OTP response shape"},
	)
	p.PINStatusAlwaysCounter = true
	p.YubiKeyOCCMetadataSW = 0x6d00
	p.YubiKeySerialSW = 0x6d00
	p.OTPSerial = true
	p.Applets[0].FCI = yubiKeyPIVFCI()
	p.Applets[0].Source = hardware(legacyYubiKeyQualification)
	// Match the observed ten-byte shape and firmware prefix with synthetic OTP status.
	p.Applets = append(p.Applets, yubiKeyOTPApplet(*p.Firmware, 10, Source{"derived", legacyYubiKeyQualification}))
	p.YubiKeyQualifiedCrypto = true
	p.SigningAlgorithms = algorithms
	p.YubiKeyAlgorithms = slices.Clone(algorithms)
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
	p.Evidence = append(p.Evidence,
		Evidence{"derived", yubiKeyManagerPIV, "Firmware-specific PIV algorithm, management authentication and native deletion capability matrix"},
		Evidence{"derived", yubiKeyCredentialRules, "PIN and PUK formats and retry limits"},
		Evidence{"synthetic", "docs/emulator.md#yubikey-5c-nfc-models", "Opaque OTP status and Management SELECT text"},
	)
	if id == YubiKey543ID || id == YubiKey573ID {
		p.Evidence = append(p.Evidence, Evidence{"synthetic", "docs/emulator.md#yubikey-5c-nfc-models", "Reduced PIV-only capability masks on the single READ CONFIG page"})
	}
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
	modern := firmware[0] > 5 || firmware[0] == 5 && firmware[1] >= 7
	if !modern {
		p.PUK.ReferenceFormat = referenceBytes6To8
	}
	p.YubiKeyAlgorithms = []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384}
	p.YubiKeyManagementAlgorithm = piv.Alg3DES
	if modern {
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

func yubiKey543Profile() Profile {
	p := yubiKey5CCryptoProfile(YubiKey543ID, Version{5, 4, 3})
	p.Source = hardware(yubiKeyCryptoQualification)
	p.YubiKeyQualifiedCrypto = true
	p.RSA2048FirstResponseChunks = []int{255, 3, 49, 241, 45, 164}
	p.Evidence = append(p.Evidence,
		Evidence{"hardware", "docs/emulator.md#yubikey-5c-nfc-models", "PIV, OTP and Management read-only identity, serial and credential metadata"},
		Evidence{"hardware", yubiKeyCryptoQualification, "P-256 import, P-256 and P-384 key agreement, and observed RSA-2048 response fragment sizes"},
		Evidence{"synthetic", yubiKeyCryptoQualification, "Reproducible cycling through observed RSA-2048 first-fragment sizes"},
	)
	return p
}

func yubiKey574Profile() Profile {
	p := yubiKey5CCryptoProfile(YubiKey574ID, Version{5, 7, 4})
	p.Source = hardware(yubiKey574Qualification)
	p.YubiKeyPagedConfigMask = yubiKey574CapabilityMask
	p.Evidence = append(p.Evidence,
		Evidence{"hardware", yubiKey574Qualification, "Two Management configuration pages and non-FIPS identity over USB"},
		Evidence{"synthetic", yubiKey574Qualification, "Management configuration retains only the captured fields used by the SDK and includes the synthetic serial"},
		Evidence{"hardware", yubiKey574Qualification, "Slot 95 RSA-3072, RSA-4096 and Ed25519 signing, X25519 agreement, qualified imports and native deletion"},
		Evidence{"derived", yubiKey574Qualification, "Slot 95 crypto qualification informs the other modeled user slots"},
	)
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

func (p *Profile) addPublicViews(standard, mirror, name string, wrapDER bool, source Source) {
	rule := CellRule{Format: PIV53, WrapDER: wrapDER, MaxSize: 16 << 10}
	p.addCell(name, standard, rule, 0x6a80, true, source)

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

// IDs returns the canonical built-in model names in sorted order.
func IDs() []string { return slices.Sorted(maps.Keys(profiles)) }

func Lookup(id string) (Profile, bool) {
	p, ok := profiles[id]
	return p.Clone(), ok
}

func hexBytes(data []byte) string { return fmt.Sprintf("%X", data) }
