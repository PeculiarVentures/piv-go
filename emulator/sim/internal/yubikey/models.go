package yubikey

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	neoID        = "yubikey-neo-3.4.9"
	yubiKey4ID   = "yubikey-4-4.2.8"
	yubiKey543ID = "yubikey-5c-nfc-5.4.3"
	yubiKey573ID = "yubikey-5c-nfc-5.7.3"
	yubiKey574ID = "yubikey-5c-nfc-5.7.4"

	deviceInfoDoc              = "docs/architecture.md#device-information-qualification"
	legacyYubiKeyQualification = "docs/emulator.md#hardware-qualified-yubikey-profiles"
	yubiKeyCryptoQualification = "docs/emulator.md#hardware-qualified-yubikey-crypto"
	yubiKey574Qualification    = "docs/emulator.md#hardware-qualified-yubikey-574"
	yubiKey574CapabilityMask   = 0x033f
	yubiKeyManagerPIV          = "https://github.com/Yubico/yubikey-manager/blob/5.9.2/yubikit/piv.py"
	yubiKeyAttestationDoc      = "docs/emulator.md#synthetic-yubikey-attestation"
	yubiKeyResetDoc            = "docs/emulator.md#yubikey-piv-factory-reset"
	yubiKeyRetryLimitsDoc      = "docs/emulator.md#yubikey-set-pin-retries"
	yubiKeyImportDoc           = "docs/emulator.md#yubikey-private-key-import"
	yubiKeyManagementDoc       = "docs/emulator.md#legacy-yubikey-management-key-rotation"
	yubiKey57ImportAgreement   = "docs/emulator.md#yubikey-57x-import-and-agreement"
	neoManagementDoc           = "docs/emulator.md#yubikey-neo-applet-identity-and-management"
	yubiKeyObjectDiagnostics   = "docs/emulator.md#yubikey-5-object-diagnostics"
	yubiKey543PutDataDoc       = "docs/emulator.md#writable-objects-on-yubikey-543"
	yubiKey543ReadDoc          = "docs/emulator.md#public-reads-on-yubikey-543"
	yubiKeyPIVReselection      = "docs/emulator.md#yubikey-543-piv-reselection"
	yubiKeyPINAuthorization    = "docs/emulator.md#yubikey-credential-authorization"
	yubiKeySlotResponses       = "docs/emulator.md#yubikey-chuid-and-private-operation-responses"
	yubiKeyCredentialRules     = "https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html"

	otpApplet        = "otp"
	managementApplet = "management"
	otpAID           = "\xa0\x00\x00\x05\x27\x20\x01"
	managementAID    = "\xa0\x00\x00\x05\x27\x47\x11\x17"
)

type parameters struct {
	metadataSW                 uint16
	serialSW                   uint16
	pukStatusSW                uint16
	occMetadataSW              uint16
	usbMask                    byte
	pagedConfigMask            uint16
	repeatConfigPage           bool
	otpSerial                  bool
	otpVersion                 profile.Version
	putDataChaining            bool
	algorithms                 []byte
	deleteKey                  bool
	qualifiedCrypto            bool
	ecdhAgreement              bool
	x25519Agreement            bool
	importAlgorithms           []byte
	signingAlgorithms          []byte
	rsa2048FirstResponseChunks []int
}

type model struct {
	profile.Profile
	parameters
}

// Models returns the built-in YubiKey profiles for simulator registration.
func Models() []driver.Model {
	definitions := []model{
		neoProfile(),
		yubiKey4Profile(),
		yubiKey543Profile(),
		yubiKey5CCryptoProfile(yubiKey573ID, profile.Version{5, 7, 3}),
		yubiKey574Profile(),
	}
	models := make([]driver.Model, 0, len(definitions))
	for _, p := range definitions {
		p.FactoryManagementKey = []byte(factoryManagementKey)
		p.TracksPINFresh = p.hasPrivateKeyOperations()
		if p.qualifiedCrypto {
			p.Evidence = append(p.Evidence, profile.Evidence{
				Kind: "hardware", Ref: yubiKeyImportDoc,
				Behavior: "RSA-1024 and RSA-2048 import in supported user slots, and P-384 import on 4.2.8 and 5.4.3",
			})
		}
		if p.ID == neoID {
			p.Evidence = append(p.Evidence, profile.Evidence{
				Kind: "hardware", Ref: yubiKeyImportDoc,
				Behavior: "6A80 for unsupported P-384 and retired-slot imports, and 6B00 for retired-slot generation",
			})
		}
		p.Evidence = append(p.Evidence, profile.Evidence{
			Kind: "derived", Ref: yubiKeyResetDoc,
			Behavior: "PIV factory reset restores credentials, retry limits, and the firmware's management algorithm while preserving attestation identity",
		})
		if p.ID == neoID || p.ID == yubiKey4ID || p.ID == yubiKey543ID {
			p.Evidence = append(p.Evidence, profile.Evidence{
				Kind: "hardware", Ref: yubiKeyResetDoc,
				Behavior: "All-padding PIN and PUK attempts, guarded PIV RESET statuses, and immediate post-reset PIN status",
			}, profile.Evidence{
				Kind: "hardware", Ref: yubiKeyRetryLimitsDoc,
				Behavior: "SET PIN RETRIES authorization, factory credentials, persistent retry limits, and firmware-specific immediate-repeat status",
			}, profile.Evidence{
				Kind: "hardware", Ref: yubiKeyPINAuthorization,
				Behavior: "Firmware-specific PIN Once authorization, all-padding CHANGE PIN attempts, short credential refusals and unsupported VERIFY references",
			})
		}
		if p.usesLegacyCrypto() {
			p.Evidence = append(p.Evidence, profile.Evidence{
				Kind: "hardware", Ref: yubiKeyManagementDoc,
				Behavior: "3DES management-key rotation through the managed SDK",
			})
		}
		if err := validateDefinition(p); err != nil {
			panic(fmt.Sprintf("invalid simulator model %s: %v", p.ID, err))
		}
		models = append(models, driver.Model{Profile: p.Profile, Driver: Driver{parameters: p.parameters}})
	}
	return models
}

func commonYubiKeyProfile(publicObjects profile.Source, writableCHUID bool) model {
	p := model{Profile: profile.Common()}
	p.AdapterKey = "yubikey"
	p.Le = "chunk61"
	p.metadataSW = 0x6d00
	p.Applets[0].FCI = iso7816.EncodeTLV(0x61, iso7816.EncodeTLV(0x4f, profile.PIVAID()))
	p.AddPIVCell("chuid", "5FC102", profile.CellRule{Format: profile.PIV53, MaxSize: 16 << 10}, 0x6a82, writableCHUID, profile.Synthetic(profile.SpecRef))
	for _, slot := range profile.PrimarySlots() {
		cert, _ := piv.ObjectIDForSlot(piv.Slot(slot))
		addSlot(&p.Profile, slot, fmt.Sprintf("%X", cert), publicObjects)
	}
	return p
}

func addSlot(p *profile.Profile, slot byte, cert string, source profile.Source) {
	addCertificate(p, slot, cert, false, source)
	p.AddPIVCell(publicKeyCellID(slot), fmt.Sprintf("5FFF%02X", slot), profile.CellRule{Format: profile.PIV53, MaxSize: 16 << 10}, iso7816.SwFileNotFound, true, source)
}

func addCertificate(p *profile.Profile, slot byte, cert string, sparse bool, source profile.Source) {
	rule := profile.CellRule{Format: profile.PIV53, WrapDER: true, MaxSize: 16 << 10, Sparse: sparse}
	p.AddPIVCell(fmt.Sprintf("slot%02x-cert", slot), cert, rule, iso7816.SwFileNotFound, true, source)
}

func publicKeyCellID(slot byte) string {
	return fmt.Sprintf("slot%02x-key", slot)
}

func neoProfile() model {
	p := commonYubiKeyProfile(profile.Hardware(yubiKeyCryptoQualification), true)
	p.ID = neoID
	p.ReaderName = "YubiKey NEO (emulated)"
	p.pukStatusSW = 0x6a88
	p.Firmware = &profile.Version{3, 4, 9}
	p.PIVVersion = &profile.Version{1, 0, 4}
	p.otpVersion = profile.Version{3, 4, 1}
	p.Le = "ignore"
	p.MaxResponse = 253
	p.PIN = profile.RetryLimits{
		Min: 1, Max: 127, Default: 3, BlockedSW: 0x6983,
		Source: profile.Hardware(legacyYubiKeyQualification), BlockOnLastFailure: true,
	}
	p.PUK = p.PIN
	p.PreservePINOnSelect = true
	p.Applets = append(p.Applets, profile.Applet{
		Name: managementApplet, AID: []byte(managementAID), ResetAuth: true,
		FCI: []byte("DFU enabled - FW version 3.4.9"), Source: profile.Hardware(neoManagementDoc),
	})
	p.Evidence = append(p.Evidence,
		profile.Evidence{Kind: "hardware", Ref: neoManagementDoc, Behavior: "OTP status 3.4.1, Management selection, blocked applet switches, and deselect recovery"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeyCryptoQualification, Behavior: "PIN Once authorization survives repeated PIV SELECT and a PIV to OTP round trip"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeyCryptoQualification, Behavior: "Empty retired-slot certificate reads return 6A82"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeyCryptoQualification, Behavior: "Authenticated writes, readbacks, and clears at 5FFF82, 5FFF95, 5FC10D, and 5FC120"},
		profile.Evidence{Kind: "derived", Ref: yubiKeyCryptoQualification, Behavior: "Retired-slot certificate storage across 5FC10D–5FC120"},
	)
	source := profile.Source{Kind: "derived", Ref: yubiKeyCryptoQualification}
	for slot := byte(0x82); piv.IsRetiredSlot(piv.Slot(slot)); slot++ {
		cert := piv.ObjectCertRetiredKeyMgmtBase + uint(slot-0x82)
		addCertificate(&p.Profile, slot, fmt.Sprintf("%X", cert), true, source)
	}
	return legacyYubiKeyCrypto(p, []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256})
}

func yubiKey4Profile() model {
	p := commonYubiKeyProfile(profile.Hardware(yubiKeyCryptoQualification), true)
	p.ID = yubiKey4ID
	p.ReaderName = "YubiKey 4 (emulated)"
	p.pukStatusSW = 0x6a80
	p.Firmware = &profile.Version{4, 2, 8}
	p.PIVVersion = &profile.Version{4, 2, 8}
	p.MaxResponse = 254
	p.MaxContinuationResponse = 255
	p.SaturateResponseHint = true
	p.usbMask = 0x3f
	p.repeatConfigPage = true
	p.PIN = profile.RetryLimits{
		Min: 1, Max: 255, Default: 3, BlockedSW: 0x6983,
		Source: profile.Hardware(legacyYubiKeyQualification), BlockOnLastFailure: true,
	}
	p.PUK = p.PIN
	p.Applets = append(p.Applets, profile.Applet{
		Name: managementApplet, AID: []byte(managementAID), ResetAuth: true,
		FCI:    []byte("Simulated YubiKey Select 4.2.8"),
		Source: profile.Source{Kind: "derived", Ref: deviceInfoDoc},
	})
	p.rsa2048FirstResponseChunks = []int{255, 5, 16, 160, 105, 95}
	p.Evidence = append(p.Evidence,
		profile.Evidence{Kind: "hardware", Ref: deviceInfoDoc, Behavior: "4.2.8 Management SELECT response length and firmware suffix, READ CONFIG fields and USB capability masks"},
		profile.Evidence{Kind: "hardware", Ref: "docs/emulator.md#yubikey-5c-nfc-models", Behavior: "Identical READ CONFIG pages 0 and 1 with or without short Le=00 on 4.2.8"},
		profile.Evidence{Kind: "synthetic", Ref: deviceInfoDoc, Behavior: "Management SELECT text before the firmware suffix"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeyCryptoQualification, Behavior: "P-384 agreement and observed RSA-2048 response fragment sizes"},
		profile.Evidence{Kind: "synthetic", Ref: yubiKeyCryptoQualification, Behavior: "Reproducible cycling through observed RSA-2048 first-fragment sizes"},
	)
	for slot := byte(0x82); piv.IsRetiredSlot(piv.Slot(slot)); slot++ {
		cert := piv.ObjectCertRetiredKeyMgmtBase + uint(slot-0x82)
		addSlot(&p.Profile, slot, fmt.Sprintf("%X", cert), profile.Hardware(yubiKeyCryptoQualification))
	}
	return legacyYubiKeyCrypto(p, []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384})
}

func legacyYubiKeyCrypto(p model, algorithms []byte) model {
	p.Source = profile.Hardware(yubiKeyCryptoQualification)
	p.Evidence = append(p.Evidence,
		profile.Evidence{Kind: "hardware", Ref: yubiKeySlotResponses, Behavior: "Management-protected CHUID writes, readback and clear, and model-specific empty-slot signing responses"},
		profile.Evidence{Kind: "hardware", Ref: legacyYubiKeyQualification, Behavior: "PIV and OTP selection and serial fallback, passive PIN, failed credential attempts, and certificate response framing"},
		profile.Evidence{Kind: "hardware", Ref: legacyYubiKeyQualification, Behavior: "Empty standard PIV object reads return 6A82 for the selectors qualified for object diagnostics"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeyCryptoQualification, Behavior: "P-256 signing, key agreement, import and certificate lifecycle on the qualified legacy card"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeyCryptoQualification, Behavior: "Missing 5FFFxx objects, management-protected standalone public-key storage, and authenticated write, readback, and clear at 5FFF02"},
		profile.Evidence{Kind: "derived", Ref: yubiKeyCryptoQualification, Behavior: "Management-protected object storage across 5FFF00–5FFFFF"},
		profile.Evidence{Kind: "synthetic", Ref: legacyYubiKeyQualification, Behavior: "Opaque trailing bytes in the measured OTP response shape"},
	)
	p.PINStatusAlwaysCounter = true
	p.occMetadataSW = 0x6d00
	p.serialSW = 0x6d00
	p.otpSerial = true
	p.Applets[0].FCI = yubiKeyPIVFCI()
	p.Applets[0].Source = profile.Hardware(legacyYubiKeyQualification)
	if p.otpVersion == (profile.Version{}) {
		p.otpVersion = *p.Firmware
	}
	// Match the observed ten-byte shape and version prefix with synthetic OTP status.
	p.Applets = append(p.Applets, yubiKeyOTPApplet(p.otpVersion, 10, profile.Source{Kind: "derived", Ref: legacyYubiKeyQualification}))
	p.qualifiedCrypto = true
	p.signingAlgorithms = algorithms
	p.algorithms = slices.Clone(algorithms)
	p.ManagementAlgorithm = piv.Alg3DES
	p.putDataChaining = true
	// Preserve existing per-slot bindings so their saved cell IDs stay stable.
	rule := profile.CellRule{Format: profile.PIV53, MaxSize: 16 << 10, Sparse: true}
	source := profile.Source{Kind: "derived", Ref: yubiKeyCryptoQualification}
	for selector := range 256 {
		if _, exists := p.Cells[publicKeyCellID(byte(selector))]; exists {
			continue
		}
		p.AddPIVCell(fmt.Sprintf("piv-5fff%02x", selector), fmt.Sprintf("5FFF%02X", selector), rule, iso7816.SwFileNotFound, true, source)
	}
	for _, selector := range []string{
		"5FC107", "0101", "0100", "0102", "0500", "6010", "6011", "3001", "6030", "9000",
		"5FC103", "5FC104", "5FC106", "5FC108", "5FC109", "5FC10C", "5FC121", "5FC122", "5FC123",
	} {
		p.Absence = append(p.Absence, profile.AbsenceRule{
			AID: profile.PIVAIDHex, Namespace: profile.PIVData,
			Prefix: selector, SelectorLen: len(selector) / 2, SW: iso7816.SwFileNotFound,
			Source: profile.Hardware(legacyYubiKeyQualification),
		})
	}
	return p
}

func yubiKey5CProfile(id string, firmware profile.Version) model {
	source := profile.Source{Kind: "derived", Ref: yubiKeyManagerPIV}
	p := commonYubiKeyProfile(source, true)
	p.ID = id
	p.ReaderName = "YubiKey 5C NFC (emulated)"
	p.Firmware = &firmware
	p.PIVVersion = &firmware
	p.otpVersion = firmware
	p.Source = source
	addYubiKey5ObjectDiagnostics(&p.Profile)
	p.Evidence = append(p.Evidence,
		profile.Evidence{Kind: "derived", Ref: yubiKeyManagerPIV, Behavior: "Firmware-specific PIV algorithm, management authentication and native deletion capability matrix"},
		profile.Evidence{Kind: "derived", Ref: yubiKeyCredentialRules, Behavior: "PIN and PUK formats and retry limits"},
		profile.Evidence{Kind: "synthetic", Ref: yubiKeyAttestationDoc, Behavior: "Shared synthetic RSA-2048, P-256, P-384, and ML-DSA-87 attestation issuers and generated-key certificates"},
		profile.Evidence{Kind: "derived", Ref: yubiKeyAttestationDoc, Behavior: "Attestation certificate reads, F9 metadata, and generated-key attestation across user slots"},
		profile.Evidence{Kind: "synthetic", Ref: "docs/emulator.md#yubikey-5c-nfc-models", Behavior: "Opaque OTP status and Management SELECT text"},
	)
	if id == yubiKey543ID || id == yubiKey573ID {
		p.Evidence = append(p.Evidence, profile.Evidence{Kind: "synthetic", Ref: "docs/emulator.md#yubikey-5c-nfc-models", Behavior: "Reduced PIV-only capability masks on the single READ CONFIG page"})
	}
	p.AttestationAlgorithms = []byte{piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384, piv.AlgMLDSA87}
	p.Bindings = append(p.Bindings, profile.Binding{
		Address: profile.Address{AID: profile.PIVAIDHex, Namespace: profile.PIVData, Selector: "5FFF01"},
		Kind:    profile.Computed, Property: "attestation-certificate", Source: profile.Synthetic(yubiKeyAttestationDoc),
	})
	p.Extended = true
	p.putDataChaining = true
	p.serialSW = iso7816.SwSuccess
	p.metadataSW = 0x6a88
	p.occMetadataSW = 0x6a88
	p.pukStatusSW = 0x6a80
	p.otpSerial = true
	p.PIN = profile.RetryLimits{
		Min: 1, Max: 255, Default: 3, BlockedSW: 0x6983,
		Source: profile.Source{Kind: "derived", Ref: yubiKeyCredentialRules}, BlockOnLastFailure: true,
		ReferenceFormat: profile.ReferenceASCII6To8,
	}
	p.PUK = p.PIN
	modern := firmware[0] > 5 || firmware[0] == 5 && firmware[1] >= 7
	if !modern {
		p.PUK.ReferenceFormat = profile.ReferenceBytes6To8
	}
	p.algorithms = []byte{piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384}
	p.ManagementAlgorithm = piv.Alg3DES
	if modern {
		p.algorithms = append(p.algorithms, piv.AlgRSA3072, piv.AlgRSA4096, piv.AlgEd25519, piv.AlgX25519)
		p.deleteKey = true
		p.ManagementAlgorithm = piv.AlgAES192
	}
	p.Applets[0].FCI = yubiKeyPIVFCI()
	p.Applets[0].Source = source
	p.Applets = append(p.Applets, yubiKeyOTPApplet(firmware, 6, source), profile.Applet{
		Name: managementApplet, AID: []byte(managementAID), ResetAuth: true, Source: source,
		FCI: []byte(fmt.Sprintf("Simulated YubiKey 5C NFC %d.%d.%d", firmware[0], firmware[1], firmware[2])),
	})
	for slot := byte(0x82); piv.IsRetiredSlot(piv.Slot(slot)); slot++ {
		cert := piv.ObjectCertRetiredKeyMgmtBase + uint(slot-0x82)
		addSlot(&p.Profile, slot, fmt.Sprintf("%X", cert), source)
	}
	return p
}

func addYubiKey5ObjectDiagnostics(p *profile.Profile) {
	source := profile.Source{Kind: "derived", Ref: yubiKeyObjectDiagnostics}
	absent := []string{
		"0101", "0100", "0102", "0500", "6010", "6011", "3001", "6030", "9000",
	}
	objects := []string{"5FC103", "5FC104", "5FC106", "5FC107", "5FC108", "5FC109", "5FC121", "5FC122", "5FFF02"}
	if p.ID == yubiKey543ID {
		source = profile.Hardware(yubiKeyObjectDiagnostics)
		rule := profile.CellRule{Format: profile.PIV53, MaxSize: 16 << 10, Sparse: true}
		for _, selector := range objects {
			p.AddPIVCell("piv-"+strings.ToLower(selector), selector, rule, iso7816.SwFileNotFound, true, source)
		}
		putDataSource := profile.Hardware(yubiKey543PutDataDoc)
		for _, selector := range []string{"5FC100", "5FC10C", "5FC123", "5FC12F", "5FFF00", "5FFF03", "5FFF10", "5FFF11"} {
			p.AddPIVCell("piv-"+strings.ToLower(selector), selector, rule, iso7816.SwFileNotFound, true, putDataSource)
		}
		p.Evidence = append(p.Evidence, profile.Evidence{
			Kind: source.Kind, Ref: source.Ref,
			Behavior: "Management-protected writes and clears of the qualified PIV objects, refused writes to 0101 and 3001, and 6A82 reads when 5FFF00 and 5FFF10 are empty",
		}, profile.Evidence{
			Kind: putDataSource.Kind, Ref: putDataSource.Ref,
			Behavior: "Additional qualified management-protected PUT DATA selectors, a 3072-byte command limit including selector, trailing bytes and Le, and readback of only the declared 53 TLV",
		})
	} else {
		absent = append(absent, "5FC10C", "5FC123")
		absent = append(absent, objects...)
	}
	for _, selector := range absent {
		p.Absence = append(p.Absence, profile.AbsenceRule{
			AID: profile.PIVAIDHex, Namespace: profile.PIVData,
			Prefix: selector, SelectorLen: len(selector) / 2, SW: iso7816.SwFileNotFound,
			Source: source,
		})
	}
	p.Evidence = append(p.Evidence, profile.Evidence{
		Kind: source.Kind, Ref: source.Ref,
		Behavior: "Empty standard object and 5FFF02 reads return 6A82, with PIN verification required for 5FC103, 5FC108, 5FC109, and 5FC121",
	})
}

func yubiKey5CCryptoProfile(id string, firmware profile.Version) model {
	p := yubiKey5CProfile(id, firmware)
	for _, algorithm := range p.algorithms {
		if algorithm != piv.AlgX25519 {
			p.signingAlgorithms = append(p.signingAlgorithms, algorithm)
		}
	}
	if firmware[0] == 5 && firmware[1] == 7 {
		p.importAlgorithms = slices.Clone(p.algorithms)
		p.ecdhAgreement = true
		p.x25519Agreement = true
		p.Evidence = append(p.Evidence, profile.Evidence{
			Kind: "derived", Ref: yubiKey57ImportAgreement,
			Behavior: "Complete import matrix and P-256, P-384, and X25519 agreement pending firmware-specific hardware qualification",
		}, profile.Evidence{
			Kind: "derived", Ref: yubiKeySlotResponses,
			Behavior: "P-256 and P-384 agreement accepts optional or trailing empty response fields and returns 6A80 for empty slots or mismatched algorithms",
		})
	}
	p.Source = profile.Source{Kind: "derived", Ref: "https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/auth-sign.html"}
	return p
}

func yubiKey543Profile() model {
	p := yubiKey5CCryptoProfile(yubiKey543ID, profile.Version{5, 4, 3})
	p.pukStatusSW = iso7816.SwReferencedDataNotFound
	p.Source = profile.Hardware(yubiKeyCryptoQualification)
	p.qualifiedCrypto = true
	p.repeatConfigPage = true
	p.rsa2048FirstResponseChunks = []int{255, 3, 49, 241, 45, 164}
	p.Absence = append(p.Absence, profile.AbsenceRule{
		AID: profile.PIVAIDHex, Namespace: profile.PIVData,
		Prefix: "7F61", SelectorLen: 2, SW: iso7816.SwFileNotFound,
		Source: profile.Hardware(yubiKey543ReadDoc),
	})
	p.Evidence = append(p.Evidence,
		profile.Evidence{Kind: "hardware", Ref: yubiKey543ReadDoc, Behavior: "Discovery Object bytes, empty 7F61 status, and GET METADATA parameters and response framing"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeySlotResponses, Behavior: "Empty-slot signing returns 6A80, P-256 and P-384 agreement accepts optional or trailing empty response fields, and empty or mismatched agreement returns 6A80"},
		profile.Evidence{Kind: "hardware", Ref: "docs/emulator.md#yubikey-5c-nfc-models", Behavior: "PIV, OTP and Management read-only identity, serial and credential metadata"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeyPIVReselection, Behavior: "PIN Once and management authorization survive repeated PIV SELECT and clear after switching through OTP or Management"},
		profile.Evidence{Kind: "hardware", Ref: "docs/emulator.md#yubikey-5c-nfc-models", Behavior: "Identical READ CONFIG pages 0 and 1 with or without short Le=00 on 5.4.3"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeyCryptoQualification, Behavior: "P-256 import, P-256 and P-384 key agreement, and observed RSA-2048 response fragment sizes"},
		profile.Evidence{Kind: "hardware", Ref: yubiKeyAttestationDoc, Behavior: "RSA-2048 F9 metadata and matching attestation certificate, generated-key attestation, and 6A80 for empty and imported slots on 5.4.3"},
		profile.Evidence{Kind: "synthetic", Ref: yubiKeyCryptoQualification, Behavior: "Reproducible cycling through observed RSA-2048 first-fragment sizes"},
	)
	return p
}

func yubiKey574Profile() model {
	p := yubiKey5CCryptoProfile(yubiKey574ID, profile.Version{5, 7, 4})
	p.Source = profile.Hardware(yubiKey574Qualification)
	p.pagedConfigMask = yubiKey574CapabilityMask
	p.Evidence = append(p.Evidence,
		profile.Evidence{Kind: "hardware", Ref: yubiKey574Qualification, Behavior: "Two Management configuration pages and non-FIPS identity over USB"},
		profile.Evidence{Kind: "synthetic", Ref: yubiKey574Qualification, Behavior: "Management configuration retains only the captured fields used by the SDK and includes the synthetic serial"},
		profile.Evidence{Kind: "hardware", Ref: yubiKey574Qualification, Behavior: "Slot 95 RSA-3072, RSA-4096 and Ed25519 signing, X25519 agreement, qualified imports and native deletion"},
		profile.Evidence{Kind: "derived", Ref: yubiKey574Qualification, Behavior: "Slot 95 crypto qualification informs the other modeled user slots"},
	)
	return p
}

func yubiKeyPIVFCI() []byte {
	// The two AIDs in the physical FCI are the PIX and RID of the PIV AID.
	aid := profile.PIVAID()
	return iso7816.EncodeTLV(0x61, append(
		iso7816.EncodeTLV(0x4f, aid[5:]),
		iso7816.EncodeTLV(0x79, iso7816.EncodeTLV(0x4f, aid[:5]))...,
	))
}

func yubiKeyOTPApplet(version profile.Version, statusBytes int, source profile.Source) profile.Applet {
	fci := make([]byte, statusBytes)
	copy(fci, version[:])
	return profile.Applet{Name: otpApplet, AID: []byte(otpAID), ResetAuth: true, FCI: fci, Source: source}
}

func validateDefinition(p model) error {
	native := len(p.algorithms) != 0
	if err := validateQualifiedCrypto(p); err != nil {
		return err
	}
	if !validAlgorithms(p.signingAlgorithms) {
		return errors.New("model signing algorithms are invalid")
	}
	for _, algorithm := range p.signingAlgorithms {
		if algorithm == piv.AlgX25519 || !slices.Contains(p.algorithms, algorithm) {
			return errors.New("model signing algorithm is unsupported")
		}
	}
	if !native && (p.PIN.Max > 15 || p.PUK.Max > 15) {
		return errors.New("model retry limits are invalid")
	}
	if native {
		size := profile.ManagementKeySize(p.ManagementAlgorithm)
		if p.Firmware == nil || p.PUK.Max == 0 || size == 0 || len(p.FactoryManagementKey) != size || !validAlgorithms(p.algorithms) {
			return errors.New("model native YubiKey capabilities are invalid")
		}
	} else if p.deleteKey || p.ManagementAlgorithm != 0 || p.PIN.ReferenceFormat != "" || p.PUK.ReferenceFormat != "" {
		return errors.New("model has unsupported native YubiKey capabilities")
	}
	if len(p.AttestationAlgorithms) != 0 && (!native || p.usesLegacyCrypto() || !slices.Equal(p.AttestationAlgorithms, []byte{piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384, piv.AlgMLDSA87})) {
		return errors.New("model has unsupported attestation capability")
	}
	computedAttestation := 0
	for _, binding := range p.Bindings {
		if binding.Kind != profile.Computed {
			continue
		}
		if len(p.AttestationAlgorithms) == 0 || binding.Address != (profile.Address{AID: profile.PIVAIDHex, Namespace: profile.PIVData, Selector: "5FFF01"}) || binding.Property != "attestation-certificate" {
			return errors.New("model has an unsupported computed binding")
		}
		computedAttestation++
	}
	if (len(p.AttestationAlgorithms) != 0) != (computedAttestation == 1) {
		return errors.New("model attestation binding is invalid")
	}
	if p.pagedConfigMask != 0 {
		firmware := profile.Version{5, 7, 4}
		_, hasManagement := p.Applet(managementApplet)
		if !native || !hasManagement || p.Firmware == nil || *p.Firmware != firmware || p.PIVVersion == nil || *p.PIVVersion != firmware ||
			p.pagedConfigMask != yubiKey574CapabilityMask || p.usbMask != 0 || p.qualifiedCrypto || p.repeatConfigPage {
			return errors.New("model has unsupported paged YubiKey device information")
		}
	}
	if err := validateImportAndAgreement(p); err != nil {
		return err
	}
	if p.AdapterKey != "yubikey" || p.PIVVersion == nil || p.MGM.Max != 0 || (p.putDataChaining && !native) ||
		!profile.ValidFailureSW(p.metadataSW) || (p.serialSW != iso7816.SwSuccess && !profile.ValidFailureSW(p.serialSW)) ||
		!profile.ValidFailureSW(p.pukStatusSW) || (p.occMetadataSW != 0 && !profile.ValidFailureSW(p.occMetadataSW)) {
		return errors.New("YubiKey model capabilities are invalid")
	}
	for _, app := range p.Applets {
		switch app.Name {
		case profile.PIV:
		case otpApplet, managementApplet:
			if app.Channel != 0 || len(app.AID) == 0 {
				return fmt.Errorf("model.Applets has an invalid %s applet", app.Name)
			}
		default:
			return errors.New("model.Applets has an unknown applet")
		}
	}
	if _, hasOTP := p.Applet(otpApplet); p.otpSerial && !hasOTP {
		return errors.New("model.Applets is missing the OTP applet")
	}
	return nil
}

func validateQualifiedCrypto(p model) error {
	if !p.qualifiedCrypto {
		if p.PreservePINOnSelect || len(p.rsa2048FirstResponseChunks) != 0 {
			return errors.New("model has unsupported YubiKey crypto behavior")
		}
		return nil
	}
	if p.Firmware == nil || p.deleteKey || !slices.Contains(p.algorithms, piv.AlgECCP256) ||
		!slices.Contains(p.signingAlgorithms, piv.AlgECCP256) {
		return errors.New("model qualified crypto capabilities are invalid")
	}
	switch *p.Firmware {
	case profile.Version{3, 4, 9}, profile.Version{4, 2, 8}:
		if p.metadataSW != iso7816.SwInsNotSupported || p.ManagementAlgorithm != piv.Alg3DES {
			return errors.New("model qualified legacy YubiKey capabilities are invalid")
		}
	case profile.Version{5, 4, 3}:
	default:
		return errors.New("model qualified crypto firmware is invalid")
	}
	neo := *p.Firmware == (profile.Version{3, 4, 9})
	if p.PreservePINOnSelect && !neo || neo && len(p.rsa2048FirstResponseChunks) != 0 ||
		slices.ContainsFunc(p.rsa2048FirstResponseChunks, func(n int) bool { return n < 1 || n > 256 }) {
		return errors.New("model qualified crypto response behavior is invalid")
	}
	return nil
}

func validateImportAndAgreement(p model) error {
	if !p.ecdhAgreement && !p.x25519Agreement && len(p.importAlgorithms) == 0 {
		return nil
	}
	if p.Firmware == nil || (*p.Firmware != (profile.Version{5, 7, 3}) && *p.Firmware != (profile.Version{5, 7, 4})) ||
		p.ecdhAgreement && (!slices.Contains(p.algorithms, piv.AlgECCP256) || !slices.Contains(p.algorithms, piv.AlgECCP384)) ||
		p.x25519Agreement && !slices.Contains(p.algorithms, piv.AlgX25519) ||
		!validAlgorithms(p.importAlgorithms) {
		return errors.New("model has unsupported YubiKey import or agreement capabilities")
	}
	for _, algorithm := range p.importAlgorithms {
		switch algorithm {
		case piv.AlgECCP256, piv.AlgECCP384, piv.AlgEd25519, piv.AlgX25519, piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072, piv.AlgRSA4096:
			if slices.Contains(p.algorithms, algorithm) && p.retainsPrivateKey(algorithm) {
				continue
			}
		}
		return errors.New("model has unsupported YubiKey import algorithm")
	}
	return nil
}

func validAlgorithms(algorithms []byte) bool {
	var seen [256]bool
	for _, algorithm := range algorithms {
		if seen[algorithm] || cryptoAlgorithm(algorithm) == "" {
			return false
		}
		seen[algorithm] = true
	}
	return true
}

// The qualified NEO and YubiKey 4 support lifecycle commands with legacy metadata.
func (p model) usesLegacyCrypto() bool {
	return p.qualifiedCrypto && p.Firmware != nil && p.Firmware[0] < 5
}

func (p parameters) importsAlgorithm(algorithm byte) bool {
	return p.qualifiedCrypto && slices.Contains(p.algorithms, algorithm) || slices.Contains(p.importAlgorithms, algorithm)
}

func (p parameters) retainsPrivateKey(algorithm byte) bool {
	return p.x25519Agreement && algorithm == piv.AlgX25519 || slices.Contains(p.signingAlgorithms, algorithm)
}

func (p parameters) hasPrivateKeyOperations() bool {
	return p.x25519Agreement || len(p.signingAlgorithms) != 0
}
