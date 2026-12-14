package yubikey

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// The physical 4.2.8 SELECT response was 30 printable bytes with the
// version at offset 25. This fixture replaces the observed banner text.
const sanitizedManagementSelect = "Sanitized select fixture 4.2.8"

func TestParseDeviceInfoPhysicalFirmwareSources(t *testing.T) {
	alpha := []byte{1, 3, 6, 0, 0, 2, 1, 0, 3, 1, 8}
	beta := []byte{1, 3, 6, 0, 0, 2, 1, 1, 3, 2, 1, 2}
	stable := []byte{5, 3, 5, 7, 4}
	for _, tc := range []struct {
		name, want          string
		selected, tag, tail []byte
		source              DeviceFirmwareSource
	}{
		{name: "version tag", want: "5.7.4", selected: []byte(sanitizedManagementSelect), tag: stable, source: DeviceFirmwareVersionTag},
		{name: "alpha over preview placeholder", want: "6.0.0.alpha.8", tag: []byte{5, 3, 0, 0, 1}, tail: iso7816.EncodeTLV(0x19, alpha), source: DeviceFirmwareQualifierTag},
		{name: "beta without version tag", want: "6.0.0.beta.258", selected: []byte("unexpected"), tag: iso7816.EncodeTLV(0x19, beta), source: DeviceFirmwareQualifierTag},
		{name: "SELECT", want: "4.2.8", selected: []byte("4.2.8"), source: DeviceFirmwareSelect},
		{name: "Edge duplicate status", want: "4.3.1", selected: append([]byte("4.3.1"), 0x90, 0), source: DeviceFirmwareSelect},
		{name: "legacy SELECT banner", want: "4.2.8", selected: []byte(sanitizedManagementSelect), source: DeviceFirmwareSelect},
		{name: "version marker", want: "4.2.8", selected: []byte("Management v4.2.8"), source: DeviceFirmwareSelect},
		{name: "no version"},
		{name: "multiple versions", selected: []byte("Management 4.2.7 and 4.2.8")},
		{name: "duplicate version tokens", selected: []byte("Management 4.2.8 and 4.2.8")},
		{name: "version followed by text", selected: []byte("Management 4.2.8 extra")},
		{name: "version followed by padding", selected: []byte("Management 4.2.8 ")},
		{name: "version from word suffix", selected: []byte("ManagementProduct4.2.8")},
		{name: "version attached to underscore", selected: []byte("Management_4.2.8")},
		{name: "version with extra component", selected: []byte("Management 4.2.8.1")},
		{name: "version with signed major", selected: []byte("Management -4.2.8")},
		{name: "version with overflowing component", selected: []byte("Management 4.2.256")},
		{name: "standalone padding", selected: []byte(" 4.2.8")},
		{name: "embedded control byte", selected: []byte("Management\x004.2.8")},
		{name: "non-ASCII banner", selected: []byte("Gerät 4.2.8")},
		{name: "BER-TLV", selected: iso7816.EncodeTLV(0x50, []byte(sanitizedManagementSelect))},
		{name: "invalid SELECT", selected: []byte("4.2")},
		{name: "SELECT development placeholder", selected: []byte("0.0.1")},
		{name: "binary development placeholder", selected: []byte("4.2.8"), tag: []byte{5, 3, 0, 0, 1}},
		{name: "duplicate version across pages", selected: []byte("4.2.8"), tag: stable, tail: stable},
		{name: "malformed qualifier cannot fall back", selected: []byte(sanitizedManagementSelect), tag: stable, tail: []byte{0x19, 1, 1}},
		{name: "malformed version cannot use qualifier", tag: []byte{5, 2, 6, 0}, tail: iso7816.EncodeTLV(0x19, alpha)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := append([]byte{1, 1, 0x10, 2, 4, 0, 0, 0, 7}, tc.tag...)
			info, err := ParseDeviceInfo([][]byte{first, tc.tail}, tc.selected)
			if err != nil || !info.HasSerial || info.Serial != 7 || !info.HasUSBSupported || info.USBSupported != 0x10 {
				t.Fatalf("unrelated facts lost: %+v, %v", info, err)
			}
			if info.FirmwareVersion != tc.want || info.FirmwareSource != tc.source || (info.FirmwareError != nil) != (tc.want == "") {
				t.Fatalf("firmware=%q source=%q err=%v, want %q from %q", info.FirmwareVersion, info.FirmwareSource, info.FirmwareError, tc.want, tc.source)
			}
			if info.PIVVersion != "" {
				t.Fatalf("standalone parser inferred an applet version: %+v", info)
			}
		})
	}
}

func TestParseDeviceInfoPresenceAndFieldDiagnostics(t *testing.T) {
	page := []byte{
		1, 1, 0x10, 2, 4, 0, 0, 0, 0, 3, 1, 0, 4, 1, 3, 5, 3, 5, 7, 4,
		0x0A, 1, 0, 0x0D, 2, 1, 0, 0x0E, 2, 0, 0,
		0x14, 3, 0xAA, 0, 0, 0x15, 1, 0, 0x16, 1, 0,
	}
	info, err := ParseDeviceInfo([][]byte{page}, nil)
	if err != nil || !info.HasSerial || info.Serial != 0 || !info.HasUSBEnabled || info.USBEnabled != 0 ||
		!info.HasNFCSupported || info.NFCSupported != 0x100 || !info.HasNFCEnabled || info.NFCEnabled != 0 ||
		!info.HasConfigLock || info.Locked || !info.HasPINComplexity || info.PINComplexity ||
		!bytes.Equal(info.FIPSCapable, []byte{0xAA, 0, 0}) || !bytes.Equal(info.FIPSApproved, []byte{0}) ||
		info.Model() != "YubiKey 5C NFC" || info.ModelError != nil {
		t.Fatalf("valid zero and absent fields were conflated: %+v, %v", info, err)
	}
	badPage := []byte{4, 1, 1, 0x0A, 1, 2, 0x19, 0}
	info, err = ParseDeviceInfo([][]byte{page, badPage}, nil)
	if err != nil || info.Model() != "" || info.ModelError == nil || info.HasFormFactor || info.HasConfigLock ||
		info.FirmwareError == nil || info.FieldErrors[4] == nil || info.FieldErrors[0x0A] == nil || info.FieldErrors[0x19] == nil ||
		!info.HasSerial || !info.HasUSBSupported || !info.HasNFCEnabled {
		t.Fatalf("malformed fields should keep independent facts: %+v, %v", info, err)
	}
	if _, err := ParseDeviceInfo([][]byte{{1, 1}, {0x10}}, nil); err == nil {
		t.Fatal("a TLV split across page boundaries must be rejected")
	}
}

func TestDeviceInfoModelAndSigningSources(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		firmware   []byte
		form       byte
		nfc, pin   bool
	}{
		{"NEO", "YubiKey NEO", []byte{5, 3, 3, 4, 9}, 1, true, false},
		{"4 FIPS", "YubiKey FIPS (4 Series)", []byte{5, 3, 4, 4, 5}, 0x81, false, false},
		{"5A", "YubiKey 5A", []byte{5, 3, 5, 7, 0}, 1, false, false},
		{"5C NFC FIPS", "YubiKey 5C NFC FIPS", []byte{5, 3, 5, 7, 4}, 0x83, true, true},
		{"unknown firmware family", "", []byte{5, 3, 7, 0, 0}, 3, true, true},
		{"unknown form", "", []byte{5, 3, 5, 7, 4}, 7, false, false},
		{"security key", "", []byte{5, 3, 5, 7, 4}, 0x43, true, false},
		{"preview", "YubiKey 5C NFC - Enhanced PIN", []byte{0x19, 12, 1, 3, 6, 0, 0, 2, 1, 0, 3, 2, 0, 8}, 3, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := append([]byte{1, 1, 0x10, 4, 1, tc.form}, tc.firmware...)
			if tc.nfc {
				page = append(page, 0x0D, 1, 0x10)
			}
			if tc.pin {
				page = append(page, 0x16, 1, 1)
			}
			info, err := ParseDeviceInfo([][]byte{page}, nil)
			if err != nil || info.FirmwareError != nil || info.Model() != tc.want {
				t.Fatalf("model=%q info=%+v, err=%v; want %q", info.Model(), info, err, tc.want)
			}
			snapshot := info.SigningDevice("0.0.1")
			if snapshot.Model != tc.want || snapshot.PIVVersion != "0.0.1" || snapshot.Firmware != info.FirmwareVersion ||
				snapshot.Evidence[0].Source != string(info.FirmwareSource) || snapshot.Evidence[len(snapshot.Evidence)-1].Source != "piv-get-version" {
				t.Fatalf("bad signing snapshot: %+v", snapshot)
			}
			if tc.name == "preview" && snapshot.Firmware != "6.0.0.alpha.8" {
				t.Fatalf("preview applet version overrode firmware: %+v", snapshot)
			}
		})
	}
	snapshot := (DeviceInfo{}).SigningDevice("5.4.3")
	if snapshot.Model != "" || snapshot.Firmware != "" {
		t.Fatalf("applet version created unsupported identity: %+v", snapshot)
	}
}

func TestDeviceInfoSigningProfilesRespectFIPSIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, wantModel string
		firmware        []byte
		form            byte
		masks           []byte
		wantProfiles    bool
	}{
		{"4.4.x without FIPS form factor", "YubiKey FIPS (4 Series)", []byte{4, 4, 5}, 1, nil, false},
		{"ordinary YubiKey 4", "YubiKey 4", []byte{4, 2, 8}, 1, nil, true},
		{"ordinary YubiKey 5", "YubiKey 5C", []byte{5, 7, 4}, 3, nil, true},
		{"FIPS form factor", "YubiKey 5C FIPS", []byte{5, 7, 4}, 0x83, nil, false},
		{"PIV FIPS capable", "YubiKey 5C FIPS", []byte{5, 7, 4}, 3, []byte{0x14, 2, 0, 2, 0x15, 1, 0}, false},
		{"PIV FIPS approved", "YubiKey 5C FIPS", []byte{5, 7, 4}, 3, []byte{0x14, 1, 0, 0x15, 1, 2}, false},
		{"unrelated FIPS bits", "YubiKey 5C", []byte{5, 7, 4}, 3, []byte{0x14, 2, 2, 0, 0x15, 1, 1}, true},
		{"malformed FIPS capable", "", []byte{5, 7, 4}, 3, []byte{0x14, 0}, false},
		{"duplicate FIPS approved on YubiKey 5", "", []byte{5, 7, 4}, 3, []byte{0x15, 1, 2, 0x15, 1, 0}, false},
		{"duplicate FIPS approved on YubiKey 4", "", []byte{4, 2, 8}, 1, []byte{0x15, 1, 2, 0x15, 1, 0}, false},
		{"duplicate FIPS approved on NEO", "", []byte{3, 4, 9}, 1, []byte{0x15, 1, 2, 0x15, 1, 0}, false},
		{"4.4.x with duplicate FIPS approved", "YubiKey FIPS (4 Series)", []byte{4, 4, 5}, 1, []byte{0x15, 1, 2, 0x15, 1, 0}, false},
		{"ordinary NEO", "YubiKey NEO", []byte{3, 4, 9}, 1, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := append([]byte{1, 1, 0x10, 4, 1, tc.form, 5, 3}, tc.firmware...)
			info, err := ParseDeviceInfo([][]byte{page, tc.masks}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if model := info.Model(); model != tc.wantModel || (info.ModelError != nil) != (tc.wantModel == "") {
				t.Errorf("model=%q error=%v, want %q", model, info.ModelError, tc.wantModel)
			}
			snapshot := info.SigningDevice(formatDeviceVersion(tc.firmware))
			if snapshot.Model != tc.wantModel || snapshot.Firmware != formatDeviceVersion(tc.firmware) {
				t.Errorf("signing device=%+v, want model=%q firmware=%q", snapshot, tc.wantModel, formatDeviceVersion(tc.firmware))
			}
			report := NewAdapter().SigningCapabilities(snapshot)
			if hasProfiles := len(report.Profiles) != 0; hasProfiles != tc.wantProfiles {
				t.Errorf("signing profile count=%d, want profiles=%t", len(report.Profiles), tc.wantProfiles)
			}
		})
	}
}

func TestReadDeviceInfoMultiplePagesKeepFramingSeparate(t *testing.T) {
	card := newDeviceInfoTestCard(t)
	padding := iso7816.EncodeTLV(0x40, bytes.Repeat([]byte{0x42}, 243))
	first := deviceInformationFrame(padding, []byte{0x10, 1, 1}, []byte{0x02, 4, 0, 0, 0, 7})
	second := deviceInformationFrame([]byte{1, 1, 0x10, 4, 1, 3, 5, 3, 4, 2, 8})
	if len(first)+len(second)-2 <= 255 {
		t.Fatal("test does not exceed one page")
	}
	pages := 0
	card.pageReply = func(_ *emulator.Card, raw []byte) ([]byte, error) {
		if !bytes.Equal(raw, []byte{0, 0x1D, byte(pages), 0}) {
			t.Fatalf("unexpected paged READ CONFIG %X", raw)
		}
		pages++
		if pages == 1 {
			return emulator.BuildSuccessResponse(first), nil
		}
		return emulator.BuildSuccessResponse(second), nil
	}
	info, err := NewAdapter().ReadDeviceInfo(t.Context(), adapters.NewSession(piv.NewClient(card)))
	if err != nil || info.Serial != 7 || info.Model() != "YubiKey 4" || pages != 2 || card.selected != "piv" {
		t.Fatalf("device information lost across pages: %+v, %v, pages=%d", info, err, pages)
	}
}

func TestStrictDeviceInformationFramingAndIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		pages      [][]byte
		pageCount  int
	}{
		{"padding", "frame length", [][]byte{{3, 4, 1, 3, 0}}, 1},
		{"empty frame", "frame length", [][]byte{{}}, 1},
		{"truncated TLV", "parse device information", [][]byte{{2, 4, 1}}, 1},
		{"nonboolean continuation", "pagination", [][]byte{deviceInformationFrame([]byte{0x10, 1, 2})}, 1},
		{"duplicate continuation", "pagination", [][]byte{deviceInformationFrame([]byte{0x10, 1, 1, 0x10, 1, 0})}, 1},
		{"duplicate identity across pages", "duplicate device information identity tag", [][]byte{
			deviceInformationFrame([]byte{0x10, 1, 1, 4, 1, 3}),
			deviceInformationFrame([]byte{4, 1, 3}),
		}, 2},
		{"unexpectedly many pages", "exceeded 256 pages", [][]byte{deviceInformationFrame([]byte{0x10, 1, 1})}, 256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := newDeviceInfoTestCard(t)
			pages := 0
			card.pageReply = func(_ *emulator.Card, raw []byte) ([]byte, error) {
				if !bytes.Equal(raw, []byte{0, 0x1D, byte(pages), 0}) {
					t.Fatalf("page %d requested incorrectly: %X", pages, raw)
				}
				frame := tc.pages[pages%len(tc.pages)]
				pages++
				return emulator.BuildSuccessResponse(frame), nil
			}
			err := piv.NewClient(card).WithTransaction(t.Context(), func(client *piv.Client) error {
				_, err := readPIVFIPSIdentity(client)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) || pages != tc.pageCount || card.selected != "piv" {
				t.Fatalf("FIPS read got %v after %d pages in %s, want %q after %d", err, pages, card.selected, tc.want, tc.pageCount)
			}
		})
	}
}

func TestPIVFIPSMaskUsesLowByteAndPreservesUnknownIdentity(t *testing.T) {
	for _, tc := range []struct {
		frame             []byte
		wantFIPS, unknown bool
	}{
		{[]byte{0x14, 2, 0x02, 0}, false, false},
		{[]byte{0x14, 3, 0, 0, 0x02}, true, false},
		{[]byte{0x15, 2, 0x02, 0}, false, true},
		{[]byte{0x15, 2, 0, 0x02}, true, false},
	} {
		t.Run(fmt.Sprintf("%X", tc.frame), func(t *testing.T) {
			info, err := ParseDeviceInfo([][]byte{tc.frame}, nil)
			if err != nil {
				t.Fatal(err)
			}
			fips, err := info.pivFIPSIdentity()
			if fips != tc.wantFIPS || (err != nil) != tc.unknown {
				t.Fatalf("FIPS identity=%t error=%v, want %t unknown=%t", fips, err, tc.wantFIPS, tc.unknown)
			}
		})
	}
}

func TestDeviceInfoReportsNFCTransportWithEmptyCapabilityMask(t *testing.T) {
	page := []byte{1, 1, 0x10, 4, 1, 3, 5, 3, 5, 7, 4, 0x0D, 1, 0}
	info, err := ParseDeviceInfo([][]byte{page}, nil)
	if err != nil || !info.HasNFCSupported || info.NFCSupported != 0 || info.Model() != "YubiKey 5C NFC" {
		t.Fatalf("info = %+v, err = %v", info, err)
	}
}
