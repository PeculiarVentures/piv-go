package yubikey

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

const (
	deviceTagUSBSupported       = 0x01
	deviceTagSerial             = 0x02
	deviceTagUSBEnabled         = 0x03
	deviceTagFormFactor         = 0x04
	deviceTagVersion            = 0x05
	deviceTagConfigLock         = 0x0A
	deviceTagNFCSupported       = 0x0D
	deviceTagNFCEnabled         = 0x0E
	deviceTagMoreData           = 0x10
	deviceTagFIPSCapable        = 0x14
	deviceTagFIPSApproved       = 0x15
	deviceTagPINComplexity      = 0x16
	deviceTagVersionQualifier   = 0x19
	deviceFormFactorFIPS        = 0x80
	deviceFormFactorSecurityKey = 0x40
	deviceFIPSPIVBit            = 0x02
	deviceCapabilityPIV         = 0x10
)

// DeviceFirmwareSource identifies the Management evidence for a physical
// firmware version. Its zero value denotes an unavailable observation.
type DeviceFirmwareSource string

const (
	DeviceFirmwareVersionTag   DeviceFirmwareSource = "management-version-tag"
	DeviceFirmwareQualifierTag DeviceFirmwareSource = "management-qualified-version-tag"
	DeviceFirmwareSelect       DeviceFirmwareSource = "management-select"
)

// DeviceInfo contains Management device information. Has fields distinguish a
// missing or invalid field from a valid zero value. FIPS masks preserve the
// card's big-endian bytes; nil means no valid observation.
type DeviceInfo struct {
	FirmwareVersion string
	FirmwareSource  DeviceFirmwareSource
	// FirmwareError and ModelError may accompany otherwise usable facts.
	FirmwareError error
	ModelError    error
	// PIVVersion is the applet version, populated by ReadDeviceInfo.
	PIVVersion string

	Serial           uint32
	HasSerial        bool
	FormFactor       byte
	HasFormFactor    bool
	USBSupported     uint16
	HasUSBSupported  bool
	USBEnabled       uint16
	HasUSBEnabled    bool
	NFCSupported     uint16
	HasNFCSupported  bool
	NFCEnabled       uint16
	HasNFCEnabled    bool
	FIPSCapable      []byte
	FIPSApproved     []byte
	PINComplexity    bool
	HasPINComplexity bool
	Locked           bool
	HasConfigLock    bool
	// FieldErrors maps malformed or repeated fields to their Management tag.
	FieldErrors map[uint]error
}

// ParseDeviceInfo decodes already framed Management device information. Each
// page contains only complete BER-TLV records, without a length prefix. The
// optional selected bytes are Management SELECT response data used for a
// physical firmware version when neither version tag is present. Transport
// framing and pagination policy belong to the caller.
func ParseDeviceInfo(pages [][]byte, selected []byte) (DeviceInfo, error) {
	decoder := newDeviceInfoDecoder()
	for _, page := range pages {
		tlvs, err := parseDeviceInfoPage(page)
		if err != nil {
			return DeviceInfo{}, err
		}
		for _, tlv := range tlvs {
			decoder.add(tlv)
		}
	}
	return decoder.info(selected), nil
}

type deviceInfoDecoder struct {
	fields map[uint][]byte
	errors map[uint]error
}

func newDeviceInfoDecoder() deviceInfoDecoder {
	return deviceInfoDecoder{fields: make(map[uint][]byte)}
}

func parseDeviceInfoPage(data []byte) ([]*iso7816.TLV, error) {
	tlvs, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, fmt.Errorf("yubikey: parse device information: %w", err)
	}
	return tlvs, nil
}

func (d *deviceInfoDecoder) add(tlv *iso7816.TLV) error {
	tag, value := tlv.Tag, tlv.Value
	var invalid bool
	switch tag {
	case deviceTagUSBSupported, deviceTagUSBEnabled, deviceTagNFCSupported, deviceTagNFCEnabled:
		invalid = len(value) < 1 || len(value) > 2
	case deviceTagSerial:
		invalid = len(value) != 4
	case deviceTagFormFactor:
		invalid = len(value) != 1
	case deviceTagVersion:
		invalid = len(value) != 3
	case deviceTagConfigLock, deviceTagPINComplexity:
		invalid = len(value) != 1 || value[0] > 1
	case deviceTagFIPSCapable, deviceTagFIPSApproved:
		invalid = len(value) == 0
	case deviceTagVersionQualifier:
		// Validate nested fields when resolving the physical version.
	default:
		return nil
	}

	var err error
	if _, seen := d.fields[tag]; seen || d.errors[tag] != nil {
		if isDeviceFIPSIdentityTag(tag) {
			err = fmt.Errorf("yubikey: duplicate device information identity tag 0x%02X", tag)
		} else {
			err = fmt.Errorf("yubikey: duplicate device information tag 0x%02X", tag)
		}
	} else if invalid {
		switch tag {
		case deviceTagFormFactor:
			err = fmt.Errorf("yubikey: invalid device information form factor")
		case deviceTagFIPSCapable, deviceTagFIPSApproved:
			err = fmt.Errorf("yubikey: invalid device information FIPS mask")
		default:
			err = fmt.Errorf("yubikey: invalid device information tag 0x%02X", tag)
		}
	}
	if err != nil {
		d.setFieldError(tag, err)
		return err
	}
	d.fields[tag] = value
	return nil
}

func (d *deviceInfoDecoder) setFieldError(tag uint, err error) {
	delete(d.fields, tag)
	if d.errors == nil {
		d.errors = make(map[uint]error)
	}
	d.errors[tag] = err
}

func (d *deviceInfoDecoder) info(selected []byte) DeviceInfo {
	info := DeviceInfo{
		FIPSCapable:  d.fields[deviceTagFIPSCapable],
		FIPSApproved: d.fields[deviceTagFIPSApproved],
	}
	if value, found := d.fields[deviceTagSerial]; found {
		info.Serial, info.HasSerial = binary.BigEndian.Uint32(value), true
	}
	if value, found := d.fields[deviceTagFormFactor]; found {
		info.FormFactor, info.HasFormFactor = value[0], true
	}
	if value, found := d.fields[deviceTagConfigLock]; found {
		info.Locked, info.HasConfigLock = value[0] == 1, true
	}
	if value, found := d.fields[deviceTagPINComplexity]; found {
		info.PINComplexity, info.HasPINComplexity = value[0] == 1, true
	}
	info.USBSupported, info.HasUSBSupported = d.capabilities(deviceTagUSBSupported)
	info.USBEnabled, info.HasUSBEnabled = d.capabilities(deviceTagUSBEnabled)
	info.NFCSupported, info.HasNFCSupported = d.capabilities(deviceTagNFCSupported)
	info.NFCEnabled, info.HasNFCEnabled = d.capabilities(deviceTagNFCEnabled)
	info.FirmwareVersion, info.FirmwareSource, info.FirmwareError = d.firmware(selected)
	info.FieldErrors = d.errors
	for _, tag := range []uint{deviceTagUSBSupported, deviceTagNFCSupported, deviceTagFormFactor, deviceTagPINComplexity} {
		if err := d.errors[tag]; err != nil {
			info.ModelError = errors.Join(info.ModelError, err)
		}
	}
	if info.ModelError == nil && (!info.enoughModelFacts() || info.FirmwareError == nil && info.modelName() == "") {
		info.ModelError = fmt.Errorf("yubikey: device information did not identify the model")
	}
	return info
}

func (d *deviceInfoDecoder) capabilities(tag uint) (uint16, bool) {
	value, ok := d.fields[tag]
	switch len(value) {
	case 1:
		return uint16(value[0]), ok
	case 2:
		return binary.BigEndian.Uint16(value), ok
	default:
		return 0, false
	}
}

func (d *deviceInfoDecoder) firmware(selected []byte) (string, DeviceFirmwareSource, error) {
	if err := errors.Join(d.errors[deviceTagVersion], d.errors[deviceTagVersionQualifier]); err != nil {
		return "", "", err
	}
	var version string
	var source DeviceFirmwareSource
	var err error
	if qualified, found := d.fields[deviceTagVersionQualifier]; found {
		version, err = qualifiedDeviceVersion(qualified)
		if err != nil {
			d.setFieldError(deviceTagVersionQualifier, err)
		}
		source = DeviceFirmwareQualifierTag
	} else if stable, found := d.fields[deviceTagVersion]; found {
		version = formatDeviceVersion(stable)
		source = DeviceFirmwareVersionTag
	} else if len(selected) != 0 {
		version, err = selectedDeviceVersion(selected)
		source = DeviceFirmwareSelect
	}
	if err != nil {
		return "", "", err
	}
	if version == "" || version == "0.0.1" {
		return "", "", fmt.Errorf("yubikey: physical firmware version unavailable")
	}
	return version, source, nil
}

func formatDeviceVersion(value []byte) string {
	return fmt.Sprintf("%d.%d.%d", value[0], value[1], value[2])
}

var (
	selectVersionToken     = regexp.MustCompile(`[0-9]+(?:\.[0-9]+){2}`)
	selectVersionSeparator = regexp.MustCompile(`[^[:alnum:]_.+-][vV]?$`)
)

func selectedDeviceVersion(selected []byte) (string, error) {
	// YubiKey Edge supplies another success status within its SELECT data.
	selected = bytes.TrimSuffix(selected, []byte{0x90, 0x00})
	for _, b := range selected {
		if b < 0x20 || b > 0x7E {
			return "", fmt.Errorf("yubikey: invalid SELECT firmware version")
		}
	}

	// Legacy Management SELECT can return a printable banner ending in the
	// version. Require one version and a boundary between it and any label.
	matches := selectVersionToken.FindAllIndex(selected, 2)
	if len(matches) != 1 || matches[0][1] != len(selected) {
		return "", fmt.Errorf("yubikey: invalid SELECT firmware version")
	}
	start := matches[0][0]
	if start != 0 {
		label := selected[:start]
		separator := selectVersionSeparator.FindIndex(label)
		if separator == nil || len(bytes.TrimSpace(label[:separator[0]])) == 0 {
			return "", fmt.Errorf("yubikey: invalid SELECT firmware version")
		}
	}

	var version [3]byte
	for i, part := range strings.Split(string(selected[start:]), ".") {
		value, err := strconv.ParseUint(part, 10, 8)
		if err != nil {
			return "", fmt.Errorf("yubikey: invalid SELECT firmware version: %w", err)
		}
		version[i] = byte(value)
	}
	return formatDeviceVersion(version[:]), nil
}

func qualifiedDeviceVersion(value []byte) (string, error) {
	tlvs, err := iso7816.ParseAllTLV(value)
	if err != nil {
		return "", fmt.Errorf("yubikey: parse firmware qualifier: %w", err)
	}
	var version []byte
	var release byte
	var iteration uint64
	seen := make(map[uint]bool)
	for _, tlv := range tlvs {
		if seen[tlv.Tag] {
			return "", fmt.Errorf("yubikey: duplicate firmware qualifier tag 0x%02X", tlv.Tag)
		}
		seen[tlv.Tag] = true
		switch tlv.Tag {
		case 1:
			if len(tlv.Value) != 3 {
				return "", fmt.Errorf("yubikey: invalid qualified firmware version")
			}
			version = tlv.Value
		case 2:
			if len(tlv.Value) != 1 || tlv.Value[0] > 2 {
				return "", fmt.Errorf("yubikey: invalid firmware release qualifier")
			}
			release = tlv.Value[0]
		case 3:
			if len(tlv.Value) < 1 || len(tlv.Value) > 8 {
				return "", fmt.Errorf("yubikey: invalid firmware release iteration")
			}
			for _, b := range tlv.Value {
				iteration = iteration<<8 | uint64(b)
			}
		}
	}
	if version == nil || !seen[2] || !seen[3] {
		return "", fmt.Errorf("yubikey: incomplete firmware qualifier")
	}
	base := formatDeviceVersion(version)
	if release == 2 {
		return base, nil
	}
	return fmt.Sprintf("%s.%s.%d", base, [2]string{"alpha", "beta"}[release], iteration), nil
}

func isDeviceFIPSIdentityTag(tag uint) bool {
	return tag == deviceTagFormFactor || tag == deviceTagFIPSCapable || tag == deviceTagFIPSApproved
}

func (d DeviceInfo) pivFIPSIdentity() (bool, error) {
	if d.FormFactor&deviceFormFactorFIPS != 0 || maskIncludesFIPSPIV(d.FIPSCapable) || maskIncludesFIPSPIV(d.FIPSApproved) {
		return true, nil
	}
	if err := errors.Join(d.FieldErrors[deviceTagFormFactor], d.FieldErrors[deviceTagFIPSCapable], d.FieldErrors[deviceTagFIPSApproved]); err != nil {
		return false, err
	}
	shape := d.FormFactor & 0x0F
	if shape >= 1 && shape <= 7 || d.FIPSCapable != nil {
		return false, nil
	}
	return false, fmt.Errorf("yubikey: device information did not identify the PIV FIPS variant")
}

func maskIncludesFIPSPIV(mask []byte) bool {
	return len(mask) != 0 && mask[len(mask)-1]&deviceFIPSPIVBit != 0
}
