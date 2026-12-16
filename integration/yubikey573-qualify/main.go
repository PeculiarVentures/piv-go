//go:build ignore

// This program records a sanitized qualification trace for a YubiKey 5C NFC.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
	"golang.org/x/term"
)

const (
	noKey         = "none"
	possibleKey   = "possible"
	confirmedKey  = "confirmed"
	cryptoVersion = "5.7.4"
)

var (
	pivAID        = []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}
	otpAID        = []byte{0xa0, 0, 0, 5, 0x27, 0x20, 1}
	managementAID = []byte{0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17}
)

type options struct {
	list, write, cryptoTest bool
	reader, out             string
	slot                    piv.Slot
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var opt options
	var slotArg string
	flags := flag.NewFlagSet("yubikey573-qualify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.BoolVar(&opt.list, "list-readers", false, "list local reader names without creating a trace")
	flags.StringVar(&opt.reader, "reader", "", "exact PC/SC reader name")
	flags.StringVar(&opt.out, "out", "", "new path for the mode-0600 JSONL trace")
	flags.BoolVar(&opt.write, "write-test", false, "authenticate and test generation and native deletion in one empty retired slot")
	flags.BoolVar(&opt.cryptoTest, "crypto-test", false, "test signing, key agreement and import on ordinary 5.7.4 in one empty retired slot")
	flags.StringVar(&slotArg, "slot", "", "optional passive retired slot or required mutation-test slot (hex 82–95)")
	if err := flags.Parse(args); err != nil {
		return opt, err
	}
	if flags.NArg() != 0 {
		return opt, errors.New("unexpected positional arguments")
	}
	if opt.list {
		if flags.NFlag() != 1 {
			return opt, errors.New("--list-readers must be used alone")
		}
		return opt, nil
	}
	if opt.reader == "" || opt.out == "" {
		return opt, errors.New("--reader and --out are required")
	}
	if slotArg != "" {
		slot, err := strconv.ParseUint(slotArg, 16, 8)
		if len(slotArg) != 2 || err != nil || slot < 0x82 || slot > 0x95 {
			return opt, errors.New("--slot must be a retired PIV slot in hex (82–95)")
		}
		opt.slot = piv.Slot(slot)
	}
	if opt.write && opt.cryptoTest {
		return opt, errors.New("--write-test and --crypto-test must be used separately")
	}
	if (opt.write || opt.cryptoTest) && opt.slot == 0 {
		return opt, errors.New("--write-test or --crypto-test requires --slot")
	}
	return opt, nil
}

type trace struct {
	encoder *json.Encoder
	sync    func() error
	err     error
}

func (t *trace) record(record any) {
	if t.err == nil {
		t.err = t.encoder.Encode(record)
	}
}

func (t *trace) checkpoint() {
	if t.err == nil && t.sync != nil {
		t.err = t.sync()
	}
}

type event struct {
	Type         string     `json:"type"`
	Stage        string     `json:"stage,omitempty"`
	Status       string     `json:"status,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	Mode         string     `json:"mode,omitempty"`
	Slot         string     `json:"slot,omitempty"`
	Algorithm    string     `json:"algorithm,omitempty"`
	KeyOrigin    string     `json:"key_origin,omitempty"`
	InputLength  *int       `json:"input_length,omitempty"`
	TemporaryKey string     `json:"temporary_key,omitempty"`
	Version      string     `json:"version,omitempty"`
	Length       *int       `json:"data_length,omitempty"`
	Fields       []tlvShape `json:"tlv,omitempty"`
}

type apduRecord struct {
	Type           string `json:"type"`
	Stage          string `json:"stage"`
	Header         string `json:"header"`
	Algorithm      string `json:"algorithm,omitempty"`
	KeyOrigin      string `json:"key_origin,omitempty"`
	Lc             int    `json:"lc"`
	Le             *int   `json:"le,omitempty"`
	CommandLength  int    `json:"command_length"`
	ResponseLength int    `json:"response_length"`
	SW             string `json:"sw,omitempty"`
	Error          string `json:"error,omitempty"`
}

type tlvShape struct {
	Tag      string     `json:"tag"`
	Length   int        `json:"length"`
	Fields   []tlvShape `json:"tlv,omitempty"`
	Value    string     `json:"value,omitempty"`
	Mask     string     `json:"capability_mask,omitempty"`
	Attempts *attempts  `json:"attempts,omitempty"`
}

type attempts struct {
	Max  byte `json:"max"`
	Left byte `json:"left"`
}

type tracedCard struct {
	piv.Card
	trace             *trace
	stage             string
	algorithm, origin string
	frames            int
	firstSW           uint16
	firstLen          int
}

func (c *tracedCard) DirectAPDUResponses(transport any) bool {
	direct, ok := c.Card.(piv.DirectAPDUCard)
	return transport == c && ok && direct.DirectAPDUResponses(c.Card)
}

func (c *tracedCard) BeginContext(ctx context.Context) error {
	if card, ok := c.Card.(interface{ BeginContext(context.Context) error }); ok {
		return card.BeginContext(ctx)
	}
	return c.Begin()
}

func (c *tracedCard) setStage(stage string) {
	c.stage, c.frames, c.firstSW, c.firstLen = stage, 0, 0, 0
}

func (c *tracedCard) Transmit(raw []byte) ([]byte, error) {
	entry := apduRecord{Type: "apdu", Stage: c.stage, Algorithm: c.algorithm, KeyOrigin: c.origin, CommandLength: len(raw)}
	if len(raw) >= 4 {
		entry.Header = fmt.Sprintf("%X", raw[:4])
	}
	cmd, parseErr := iso7816.ParseCommand(raw)
	if parseErr == nil {
		entry.Lc = len(cmd.Data)
		// ParseCommand owns a copy of the payload. Keep no extra copy.
		clear(cmd.Data)
		if cmd.Le >= 0 {
			entry.Le = &cmd.Le
		}
	}

	response, err := c.Card.Transmit(raw)
	c.frames++
	entry.ResponseLength = len(response)
	switch {
	case err != nil:
		entry.Error = "transport_error"
	case len(response) < 2:
		entry.Error = "short_response"
	default:
		sw := binary.BigEndian.Uint16(response[len(response)-2:])
		entry.SW = fmt.Sprintf("%04X", sw)
		if c.frames == 1 {
			c.firstSW, c.firstLen = sw, len(response)
		}
	}
	c.trace.record(entry)
	return response, err
}

func (c *tracedCard) directEmpty(status uint16) bool {
	return c.frames == 1 && c.firstSW == status && c.firstLen == 2
}

type failure struct {
	stage, reason string
}

func (f *failure) Error() string { return f.stage + ": " + f.reason }

type run struct {
	ctx           context.Context
	opt           options
	client        *piv.Client
	wire          *tracedCard
	trace         *trace
	failure       *failure
	cryptoFailure error
	tempKey       string
	unsupported   bool
	pivVersion    string
}

func (r *run) execute(stage string, cmd iso7816.Command, direct bool) (*iso7816.Response, error) {
	r.wire.setStage(stage)
	var res *iso7816.Response
	var err error
	if direct {
		res, err = r.client.ExecuteSingle(&cmd)
	} else {
		res, err = r.client.Execute(&cmd)
	}
	if err != nil {
		return nil, &failure{stage, "exchange_failed"}
	}
	return res, nil
}

func (r *run) markIssue(stage, reason string) {
	r.trace.record(event{Type: "observation", Stage: stage, Status: "discrepancy", Reason: reason})
	if r.failure == nil {
		r.failure = &failure{stage, reason}
	}
}

func (r *run) selectApplet(stage string, aid []byte) (*iso7816.Response, error) {
	res, err := r.execute(stage, iso7816.Command{Ins: 0xa4, P1: 4, Data: aid, Le: 256}, false)
	if err != nil {
		return nil, err
	}
	if res.IsSuccess() && bytes.Equal(aid, pivAID) {
		fields, valid := shapes(res.Data, "fci", 0)
		e := event{Type: "observation", Stage: stage, Fields: fields, Length: length(res.Data)}
		if !valid {
			e.Status = "unparsed_fci"
		}
		r.trace.record(e)
	}
	return res, nil
}

func (r *run) restore(stage string) error {
	res, err := r.selectApplet(stage, pivAID)
	if err != nil {
		return err
	}
	if !res.IsSuccess() {
		return &failure{stage, "piv_restore_failed"}
	}
	return nil
}

func (r *run) finishAppletSwitch(stage string, result *error) {
	// Even a failed exchange may have selected the applet. The only
	// recovery APDU is a best-effort PIV SELECT on the same transaction.
	restoreErr := r.restore(stage)
	if restoreErr != nil {
		r.trace.record(event{Type: "observation", Stage: stage, Status: "failed", Reason: "piv_restore_failed"})
		if *result == nil {
			*result = restoreErr
		}
	}
}

func (r *run) recordVersion(stage string, data []byte) string {
	version := fmt.Sprintf("%d.%d.%d", data[0], data[1], data[2])
	r.trace.record(event{Type: "observation", Stage: stage, Version: version})
	return version
}

func (r *run) readOTP() (result error) {
	defer r.finishAppletSwitch("piv-restore-after-otp", &result)
	selected, err := r.selectApplet("otp-select", otpAID)
	if err != nil {
		return err
	}
	if !selected.IsSuccess() {
		r.markIssue("otp-select", "unexpected_status")
	} else {
		res, err := r.execute("otp-status", iso7816.Command{Ins: 0x03, Le: -1}, false)
		if err != nil {
			return err
		}
		if !res.IsSuccess() || len(res.Data) != 6 {
			r.markIssue("otp-status", "version_unavailable")
		} else if version := r.recordVersion("otp-status", res.Data); r.pivVersion != "" && version != r.pivVersion {
			r.markIssue("otp-status", "version_mismatch")
		}
	}
	return nil
}

func (r *run) readManagement(serial []byte) (result error) {
	defer r.finishAppletSwitch("piv-restore-after-management", &result)
	selected, err := r.selectApplet("management-select", managementAID)
	if err != nil {
		return err
	}
	if !selected.IsSuccess() {
		r.markIssue("management-select", "unexpected_status")
		return nil
	}
	var pages [][]byte
	managementVersionsMatch := true
	for page := 0; page <= 0xff; page++ {
		res, err := r.execute("management-config", iso7816.Command{Ins: 0x1d, P1: byte(page), Le: -1}, false)
		if err != nil {
			return err
		}
		if !res.IsSuccess() || len(res.Data) == 0 || int(res.Data[0]) != len(res.Data)-1 {
			r.markIssue("management-config", "config_unavailable")
			break
		}
		data := res.Data[1:]
		fields, valid := shapes(data, "management", 0)
		r.trace.record(event{Type: "observation", Stage: "management-config", Fields: fields})
		if !valid {
			r.markIssue("management-config", "invalid_config")
			break
		}

		values, unique := tlvValues(data, "management")
		more, seen := values[0x10]
		if !unique || seen && (len(more) != 1 || more[0] > 1) {
			r.markIssue("management-config", "invalid_config")
			break
		}
		if version, seen := values[0x05]; seen {
			if len(version) != 3 || r.recordVersion("management-version-tag", version) != r.pivVersion {
				managementVersionsMatch = false
			}
		}
		pages = append(pages, data)
		if !seen || more[0] == 0 {
			r.checkManagement(pages, selected.Data, serial, managementVersionsMatch)
			break
		}
		if page == 0xff {
			r.markIssue("management-config", "pagination_limit")
		}
	}
	return nil
}

func (r *run) checkManagement(pages [][]byte, selected, serial []byte, versionsMatch bool) {
	info, err := yubikey.ParseDeviceInfo(pages, selected)
	// The parser reports conflicts within each version source. Also compare a
	// recognizable version in SELECT and any standalone version tags.
	selectInfo, _ := yubikey.ParseDeviceInfo(nil, selected)
	if err != nil || len(info.FieldErrors) != 0 || info.FirmwareError != nil {
		r.markIssue("management-identity", "invalid_config")
		return
	}
	r.trace.record(event{Type: "observation", Stage: "management-version", Version: info.FirmwareVersion})
	if selectInfo.FirmwareError == nil {
		r.trace.record(event{Type: "observation", Stage: "management-select-version", Version: selectInfo.FirmwareVersion})
	}
	if r.pivVersion != "" && (!versionsMatch || info.FirmwareVersion != r.pivVersion ||
		selectInfo.FirmwareError == nil && selectInfo.FirmwareVersion != r.pivVersion) {
		r.markIssue("management-identity", "version_mismatch")
	}
	// Identify the target by its reported USB-C NFC form factor and PIV
	// capabilities so the SDK model-name table does not cap the version range.
	// Exact shape 03 and zero FIPS masks exclude flagged variants.
	const pivCapability = 0x10
	if !info.HasFormFactor || info.FormFactor != 3 || info.PINComplexity ||
		!info.HasUSBSupported || info.USBSupported&pivCapability == 0 ||
		!info.HasNFCSupported || info.NFCSupported&pivCapability == 0 ||
		anyNonzero(info.FIPSCapable) || anyNonzero(info.FIPSApproved) {
		r.markIssue("management-identity", "model_unproven")
	} else {
		r.trace.record(event{Type: "observation", Stage: "management-identity", Status: "ordinary_yubikey_5c_nfc"})
	}
	if info.HasSerial && len(serial) == 4 {
		if binary.BigEndian.Uint32(serial) != info.Serial {
			r.markIssue("serial-comparison", "serial_mismatch")
		} else {
			r.trace.record(event{Type: "observation", Stage: "serial-comparison", Status: "matched"})
		}
	}
}

func anyNonzero(data []byte) bool {
	for _, raw := range data {
		if raw != 0 {
			return true
		}
	}
	return false
}

func length(data []byte) *int {
	size := len(data)
	return &size
}

func knownTag(kind string, tag uint) bool {
	switch kind {
	case "fci":
		switch tag {
		case 0x61, 0x6f, 0x4f, 0x50, 0x79, 0x73, 0xa5, 0x5f50, 0x5f52, 0x84:
			return true
		}
	case "management":
		switch tag {
		case 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a, 0x0d, 0x0e, 0x10, 0x14, 0x15, 0x16, 0x19:
			return true
		}
	case "metadata", "retry":
		return tag >= 1 && tag <= 6
	case "public-key":
		return tag == 0x81 || tag == 0x82 || tag == 0x86
	}
	return false
}

func shapes(data []byte, kind string, depth int) ([]tlvShape, bool) {
	fields, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, false
	}
	var result []tlvShape
	for _, field := range fields {
		if !knownTag(kind, field.Tag) {
			continue
		}
		t := tlvShape{Tag: fmt.Sprintf("%02X", field.Tag), Length: len(field.Value)}
		switch kind {
		case "fci":
			switch field.Tag {
			case 0x61, 0x6f, 0x79, 0x73, 0xa5:
				if depth < 2 {
					t.Fields, _ = shapes(field.Value, kind, depth+1)
				}
			}
		case "management":
			switch field.Tag {
			case 0x01, 0x03, 0x0d, 0x0e:
				// Yubikit's application bits plus its two CCID flags.
				t.Mask = capabilityMask(field.Value, 0x073f)
			case 0x04:
				if bytes.Equal(field.Value, []byte{3}) {
					t.Value = "usb_c_keychain"
				}
			case 0x14, 0x15:
				t.Mask = capabilityMask(field.Value, 0x001f)
				if len(field.Value) != 0 {
					t.Value = "clear"
					if anyNonzero(field.Value) {
						t.Value = "set"
					}
				}
			}
		case "metadata", "retry":
			switch field.Tag {
			case 0x01:
				if len(field.Value) == 1 {
					t.Value = algorithmName(field.Value[0])
				}
			case 0x02:
				if len(field.Value) == 2 && field.Value[0] <= 3 && field.Value[1] <= 3 {
					t.Value = fmt.Sprintf("pin=%d touch=%d", field.Value[0], field.Value[1])
				}
			case 0x03:
				if bytes.Equal(field.Value, []byte{1}) {
					t.Value = "generated"
				}
			case 0x04:
				t.Fields, _ = shapes(field.Value, "public-key", 0)
			case 0x06:
				if kind == "retry" && validAttempts(field.Value) {
					t.Attempts = &attempts{Max: field.Value[0], Left: field.Value[1]}
				}
			}
		}
		result = append(result, t)
	}
	return result, true
}

func capabilityMask(data []byte, allowed uint16) string {
	switch len(data) {
	case 1:
		return fmt.Sprintf("%04X", uint16(data[0])&allowed)
	case 2:
		return fmt.Sprintf("%04X", binary.BigEndian.Uint16(data)&allowed)
	}
	return ""
}

func tlvValues(data []byte, kind string) (map[uint][]byte, bool) {
	fields, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, false
	}
	values := make(map[uint][]byte, len(fields))
	for _, field := range fields {
		if !knownTag(kind, field.Tag) {
			continue
		}
		if _, seen := values[field.Tag]; seen {
			return nil, false
		}
		values[field.Tag] = field.Value
	}
	return values, true
}

func validAttempts(data []byte) bool {
	return len(data) == 2 && data[0] != 0 && data[1] <= data[0]
}

func algorithmName(algorithm byte) string {
	switch algorithm {
	case piv.AlgRSA3072:
		return "RSA-3072"
	case piv.AlgRSA4096:
		return "RSA-4096"
	case piv.AlgEd25519:
		return "Ed25519"
	case piv.AlgX25519:
		return "X25519"
	case piv.AlgRSA1024:
		return "RSA-1024"
	case piv.AlgRSA2048:
		return "RSA-2048"
	case piv.AlgECCP256:
		return "P-256"
	case piv.AlgECCP384:
		return "P-384"
	case piv.Alg3DES:
		return "3DES"
	case piv.AlgAES128:
		return "AES-128"
	case piv.AlgAES192:
		return "AES-192"
	case piv.AlgAES256:
		return "AES-256"
	case 0xff:
		return "pin_or_puk"
	}
	return ""
}

func (r *run) metadata(stage string, reference byte) (*iso7816.Response, map[uint][]byte, error) {
	res, err := r.execute(stage, iso7816.Command{Ins: 0xf7, P2: reference, Le: -1}, false)
	if err != nil || !res.IsSuccess() {
		return res, nil, err
	}
	kind := "metadata"
	if reference == 0x80 || reference == 0x81 {
		kind = "retry"
	}
	fields, _ := shapes(res.Data, kind, 0)
	r.trace.record(event{Type: "observation", Stage: stage, Fields: fields})
	values, valid := tlvValues(res.Data, kind)
	if !valid {
		return res, nil, &failure{stage, "invalid_metadata"}
	}
	return res, values, nil
}

func (r *run) inspect() (byte, error) {
	selected, err := r.selectApplet("piv-select", pivAID)
	if err != nil {
		return 0, err
	}
	if !selected.IsSuccess() {
		return 0, &failure{"piv-select", "unexpected_status"}
	}

	version, err := r.execute("piv-version", iso7816.Command{Ins: 0xfd, Le: -1}, true)
	if err != nil {
		return 0, err
	}
	if !version.IsSuccess() || len(version.Data) != 3 {
		r.markIssue("piv-version", "version_unavailable")
	} else {
		r.pivVersion = r.recordVersion("piv-version", version.Data)
		if bytes.Compare(version.Data, []byte{5, 7, 0}) < 0 {
			r.markIssue("piv-version", "version_below_minimum")
		} else if r.opt.cryptoTest && r.pivVersion != cryptoVersion {
			r.markIssue("piv-version", "crypto_test_requires_5_7_4")
		}
	}

	for _, ref := range []struct {
		stage     string
		reference byte
	}{{"pin-metadata", 0x80}, {"puk-metadata", 0x81}} {
		res, values, err := r.metadata(ref.stage, ref.reference)
		if err != nil && res == nil {
			return 0, err
		}
		if err != nil || !res.IsSuccess() || !validAttempts(values[0x06]) {
			r.markIssue(ref.stage, "retry_metadata_unavailable")
		} else if r.opt.cryptoTest && ref.reference == 0x80 && values[0x06][1] == 0 {
			r.markIssue(ref.stage, "pin_blocked")
		}
	}

	var managementAlgorithm byte
	res, values, err := r.metadata("management-key-metadata", byte(piv.SlotManagement))
	if err != nil && res == nil {
		return 0, err
	}
	if err == nil && res.IsSuccess() && len(values[1]) == 1 {
		switch values[1][0] {
		case piv.Alg3DES, piv.AlgAES128, piv.AlgAES192, piv.AlgAES256:
			managementAlgorithm = values[1][0]
		}
	}
	if managementAlgorithm == 0 {
		r.markIssue("management-key-metadata", "management_algorithm_unproven")
	}

	const occStage = "occ-metadata"
	_, err = r.execute(occStage, iso7816.Command{Ins: 0xf7, P2: 0x96, Le: -1}, true)
	if err != nil {
		return 0, err
	}
	switch {
	case r.wire.directEmpty(0x6a88), r.wire.directEmpty(0x6d00), r.wire.directEmpty(0x6e00):
		r.trace.record(event{Type: "observation", Stage: occStage, Status: "unavailable"})
	default:
		r.markIssue(occStage, "non_bio_unproven")
	}

	res, err = r.execute("piv-serial", iso7816.Command{Ins: 0xf8, Le: 256}, true)
	if err != nil {
		return 0, err
	}
	r.trace.record(event{Type: "observation", Stage: "piv-serial", Length: length(res.Data)})
	var serial []byte
	if res.IsSuccess() && len(res.Data) == 4 {
		serial = res.Data
	} else {
		r.markIssue("piv-serial", "serial_unavailable")
	}

	if r.opt.slot != 0 {
		res, values, err := r.metadata("selected-slot-metadata", byte(r.opt.slot))
		if err != nil && res == nil {
			return 0, err
		}
		switch {
		case err == nil && res.IsSuccess() && len(values[1]) == 1:
			r.trace.record(event{Type: "observation", Stage: "selected-slot-metadata", Status: "present"})
		case r.wire.directEmpty(0x6a88):
			r.trace.record(event{Type: "observation", Stage: "selected-slot-metadata", Status: "absent"})
		default:
			r.markIssue("selected-slot-metadata", "slot_metadata_unavailable")
		}
	}

	if err := r.readOTP(); err != nil {
		return 0, err
	}
	if err := r.readManagement(serial); err != nil {
		return 0, err
	}
	if r.failure != nil {
		return 0, r.failure
	}
	return managementAlgorithm, nil
}

func (r *run) emptySlot(stage string) error {
	slot := r.opt.slot
	certID, certErr := piv.ObjectIDForSlot(slot)
	publicID, publicErr := yubikey.PublicKeyObjectID(slot)
	if slot < 0x82 || slot > 0x95 || certErr != nil || publicErr != nil {
		return &failure{stage, "invalid_retired_slot"}
	}

	if _, _, err := r.metadata(stage+"-metadata", byte(slot)); err != nil {
		return err
	}
	if !r.wire.directEmpty(iso7816.SwReferencedDataNotFound) {
		return &failure{stage + "-metadata", "private_key_absence_unproven"}
	}
	for _, object := range []struct {
		name string
		id   uint
	}{{"certificate", certID}, {"standalone-public-key", publicID}} {
		readStage := stage + "-" + object.name
		// Only direct, empty 6A82 or 6A88 establish absence. A continuation
		// status, a populated object or any other response denies mutation.
		_, err := r.execute(readStage, iso7816.Command{
			Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(object.id)), Le: 256,
		}, true)
		if err != nil {
			return err
		}
		if !r.wire.directEmpty(iso7816.SwFileNotFound) && !r.wire.directEmpty(iso7816.SwReferencedDataNotFound) {
			return &failure{readStage, "object_absence_unproven"}
		}
	}
	return nil
}

func (r *run) verifyOwnedKey(stage string, algorithm, origin byte, expected crypto.PublicKey) error {
	res, values, err := r.metadata(stage, byte(r.opt.slot))
	if err != nil {
		return err
	}
	if !res.IsSuccess() || !bytes.Equal(values[1], []byte{algorithm}) || len(values[2]) != 2 ||
		!bytes.Equal(values[3], []byte{origin}) || len(values[4]) == 0 {
		return &failure{stage, "key_ownership_unproven"}
	}
	if _, unique := tlvValues(values[4], "public-key"); !unique {
		return &failure{stage, "invalid_public_key_template"}
	}
	key, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7f49, values[4])))
	if err != nil {
		return &failure{stage, "invalid_public_key_template"}
	}
	if opaque, ok := key.(*piv.OpaquePublicKey); ok && opaque.Algorithm == 0 {
		opaque.Algorithm = algorithm
	}
	keyAlgorithm, keyErr := piv.PublicKeyAlgorithm(key)
	expectedAlgorithm, expectedErr := piv.PublicKeyAlgorithm(expected)
	if keyErr != nil || expectedErr != nil || keyAlgorithm != algorithm || expectedAlgorithm != algorithm ||
		!piv.PublicKeysEqual(expected, key) {
		return &failure{stage, "public_key_mismatch"}
	}
	for _, public := range []crypto.PublicKey{expected, key} {
		if rsaKey, ok := public.(*rsa.PublicKey); ok {
			expectedBits := 3072
			if algorithm == piv.AlgRSA4096 {
				expectedBits = 4096
			}
			if rsaKey.N.BitLen() != expectedBits {
				return &failure{stage, "unexpected_rsa_modulus_size"}
			}
		}
	}
	return nil
}

func (r *run) algorithm(stage, status string, algorithm byte) {
	r.trace.record(event{
		Type: "algorithm", Stage: stage, Status: status, Algorithm: algorithmName(algorithm), KeyOrigin: r.wire.origin, TemporaryKey: r.tempKey,
	})
}

func (r *run) ready() error {
	r.trace.checkpoint()
	if r.trace.err != nil {
		return &failure{"trace", "trace_write_failed"}
	}
	if r.ctx.Err() != nil {
		return &failure{"interrupt", "interrupted"}
	}
	return nil
}

func (r *run) testKey(algorithm byte, private crypto.PrivateKey, public crypto.PublicKey) error {
	stage, origin, keyOrigin := "generate", byte(1), "generated"
	if private != nil {
		stage, origin, keyOrigin = "import", 2, "imported"
	}
	r.wire.algorithm, r.wire.origin = algorithmName(algorithm), keyOrigin
	defer func() { r.wire.algorithm, r.wire.origin = "", "" }()

	if err := r.emptySlot("before-" + stage); err != nil {
		return err
	}
	r.tempKey = possibleKey
	r.algorithm(stage, "pending", algorithm)
	if err := r.ready(); err != nil {
		r.tempKey = noKey
		return err
	}

	r.wire.setStage(stage)
	var err error
	if private == nil {
		public, err = r.client.GenerateKeyPair(r.opt.slot, algorithm)
	} else {
		err = r.client.ImportKey(r.opt.slot, algorithm, private, piv.PinPolicyOnce, piv.TouchPolicyNever)
	}
	if err != nil {
		sw, direct := piv.CommandResponseStatus(err)
		// A direct refusal and an independently empty slot allow the next
		// case. An error after an earlier fragment leaves ownership unproven.
		if direct && r.wire.directEmpty(sw) && (sw == 0x6a80 || sw == 0x6a81 || sw == 0x6d00) {
			if err := r.emptySlot("after-refusal"); err != nil {
				return err
			}
			r.tempKey = noKey
			r.unsupported = true
			r.algorithm(stage, "unsupported", algorithm)
			return r.ready()
		}
		return &failure{stage, stage + "_failed_or_unproven"}
	}

	metadataStage := keyOrigin + "-key-metadata"
	if err := r.verifyOwnedKey(metadataStage, algorithm, origin, public); err != nil {
		return err
	}
	r.tempKey = confirmedKey
	r.algorithm(metadataStage, "public_key_matches", algorithm)
	r.trace.checkpoint()

	if r.opt.cryptoTest && r.ready() == nil {
		if err := r.checkPrivateOperations(algorithm, public); err != nil && r.cryptoFailure == nil {
			r.cryptoFailure = err
		}
		// The extra APDUs separate use from cleanup. Reconfirm the exact key
		// before deleting it, including when a private operation failed.
		if err := r.verifyOwnedKey("before-delete-metadata", algorithm, origin, public); err != nil {
			r.tempKey = possibleKey
			return err
		}
	}

	// Once ownership is proven, attempt cleanup even if logging failed or
	// the operator interrupted. Never retry a native deletion.
	r.tempKey = possibleKey
	r.algorithm("native-delete", "pending", algorithm)
	res, err := r.execute("native-delete", iso7816.Command{Ins: 0xf6, P1: 0xff, P2: byte(r.opt.slot), Le: -1}, true)
	if err != nil {
		return err
	}
	if !res.IsSuccess() || !r.wire.directEmpty(iso7816.SwSuccess) {
		if r.wire.directEmpty(0x6d00) || r.wire.directEmpty(0x6a81) || r.wire.directEmpty(0x6982) {
			r.tempKey = confirmedKey
		}
		return &failure{"native-delete", "cleanup_failed_or_unproven"}
	}
	if err := r.emptySlot("after-delete"); err != nil {
		return err
	}
	r.tempKey = noKey
	r.algorithm("after-delete", keyOrigin+"_and_deleted", algorithm)
	return r.ready()
}

const qualificationMessage = "piv-go 5.7.4 synthetic qualification"

func (r *run) checkPrivateOperations(algorithm byte, key crypto.PublicKey) error {
	switch public := key.(type) {
	case *rsa.PublicKey:
		digest := sha256.Sum256([]byte(qualificationMessage))
		for _, test := range []struct {
			stage  string
			opts   piv.RSASignOptions
			verify func([]byte) error
		}{
			{"rsa-pkcs1-v15-sha256", piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256}, func(signature []byte) error {
				return rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature)
			}},
			{"rsa-pss-sha256", piv.RSAPSSOptions{Hash: crypto.SHA256, MGF1Hash: crypto.SHA256, SaltLength: sha256.Size}, func(signature []byte) error {
				return rsa.VerifyPSS(public, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: sha256.Size})
			}},
		} {
			r.wire.setStage(test.stage)
			sig, err := r.client.SignRSA(algorithm, r.opt.slot, public, digest[:], test.opts)
			if err := r.privateResult(test.stage, len(digest), len(sig), err, err == nil && test.verify(sig) == nil); err != nil {
				return err
			}
		}
		return nil
	case *ecdsa.PublicKey:
		const stage = "ecdsa-p256-sha256"
		digest := sha256.Sum256([]byte(qualificationMessage))
		r.wire.setStage(stage)
		sig, err := r.client.SignECDSA(algorithm, r.opt.slot, public, digest[:])
		return r.privateResult(stage, len(digest), len(sig), err, err == nil && ecdsa.VerifyASN1(public, digest[:], sig))
	case ed25519.PublicKey:
		return r.checkEd25519(public)
	case *ecdh.PublicKey:
		return r.checkX25519(public)
	case *piv.OpaquePublicKey:
		switch algorithm {
		case piv.AlgEd25519:
			return r.checkEd25519(ed25519.PublicKey(public.Raw))
		case piv.AlgX25519:
			peer, err := ecdh.X25519().NewPublicKey(public.Raw)
			if err != nil {
				return r.privateResult("x25519-ecdh", 0, 0, err, false)
			}
			return r.checkX25519(peer)
		}
	}
	return r.privateResult("verify-private-operation", 0, 0, errors.New("unexpected public key type"), false)
}

func (r *run) checkEd25519(public ed25519.PublicKey) error {
	if len(public) != ed25519.PublicKeySize {
		return r.privateResult("ed25519-sign", 0, 0, errors.New("invalid public key"), false)
	}
	for _, message := range [][]byte{nil, []byte(qualificationMessage)} {
		const stage = "ed25519-sign"
		r.wire.setStage(stage)
		signature, err := r.client.Sign(piv.AlgEd25519, r.opt.slot, message, piv.RSASignHashNone)
		if err := r.privateResult(stage, len(message), len(signature), err, err == nil && ed25519.Verify(public, message, signature)); err != nil {
			return err
		}
	}
	return nil
}

func (r *run) checkX25519(public *ecdh.PublicKey) error {
	const stage = "x25519-ecdh"
	host, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return r.privateResult(stage, 0, 0, err, false)
	}
	expected, err := host.ECDH(public)
	if err != nil {
		return r.privateResult(stage, 0, 0, err, false)
	}
	defer clear(expected)
	peer := host.PublicKey().Bytes()
	r.wire.setStage(stage)
	got, err := r.client.CalculateSecret(r.opt.slot, peer)
	defer clear(got)
	return r.privateResult(stage, len(peer), len(got), err, bytes.Equal(expected, got))
}

func (r *run) privateResult(stage string, inputLength, outputLength int, exchangeErr error, verified bool) error {
	record := event{
		Type: "operation", Stage: stage, Algorithm: r.wire.algorithm, KeyOrigin: r.wire.origin,
		InputLength: &inputLength, Length: &outputLength, TemporaryKey: r.tempKey,
		Status: "verified",
	}
	if exchangeErr != nil {
		record.Status, record.Reason = "failed", "operation_failed"
	} else if !verified {
		record.Status, record.Reason = "failed", "verification_failed"
	}
	r.trace.record(record)
	if record.Reason != "" {
		return &failure{stage, record.Reason}
	}
	return r.ready()
}

func newImportKey(algorithm byte) (crypto.PrivateKey, crypto.PublicKey, error) {
	switch algorithm {
	case piv.AlgRSA3072, piv.AlgRSA4096:
		size := 3072
		if algorithm == piv.AlgRSA4096 {
			size = 4096
		}
		key, err := rsa.GenerateKey(rand.Reader, size)
		if err != nil {
			return nil, nil, err
		}
		return key, key.Public(), nil
	case piv.AlgECCP256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return key, key.Public(), nil
	case piv.AlgEd25519:
		public, private, err := ed25519.GenerateKey(rand.Reader)
		return private, public, err
	case piv.AlgX25519:
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return key, key.PublicKey(), nil
	}
	return nil, nil, errors.New("unsupported import algorithm")
}

func (r *run) qualify(client *piv.Client, readKey, readPIN func() ([]byte, error)) error {
	r.client = client
	managementAlgorithm, err := r.inspect()
	if err != nil {
		return err
	}
	if err := r.ready(); err != nil {
		return err
	}
	if !r.opt.write && !r.opt.cryptoTest {
		return nil
	}
	if err := r.emptySlot("initial-slot-check"); err != nil {
		return err
	}
	if err := r.ready(); err != nil {
		return err
	}

	key, err := readKey()
	defer clear(key)
	if err != nil || piv.ValidateManagementKey(managementAlgorithm, key) != nil {
		return &failure{"management-key-input", "invalid_or_unavailable_key"}
	}
	if err := r.ready(); err != nil {
		return err
	}
	if r.opt.cryptoTest {
		if err := r.verifyCurrentPIN(readPIN); err != nil {
			return err
		}
	}
	r.wire.setStage("management-authenticate")
	if err := client.AuthenticateManagementKeyWithAlgorithm(managementAlgorithm, key); err != nil {
		return &failure{"management-authenticate", "authentication_failed"}
	}
	clear(key)

	algorithms := []byte{piv.AlgRSA3072, piv.AlgRSA4096, piv.AlgEd25519, piv.AlgX25519}
	for _, algorithm := range algorithms {
		if err := r.ready(); err != nil {
			return err
		}
		if err := r.testKey(algorithm, nil, nil); err != nil {
			return err
		}
	}
	if r.opt.cryptoTest {
		// Exercise single-frame imports before the larger RSA key blobs.
		for _, algorithm := range []byte{piv.AlgECCP256, piv.AlgEd25519, piv.AlgX25519, piv.AlgRSA3072, piv.AlgRSA4096} {
			if err := r.ready(); err != nil {
				return err
			}
			if err := r.testImport(algorithm); err != nil {
				return err
			}
		}
		if r.cryptoFailure != nil {
			return r.cryptoFailure
		}
	}
	return nil
}

func (r *run) verifyCurrentPIN(readPIN func() ([]byte, error)) error {
	pin, err := readPIN()
	defer clear(pin)
	if err != nil || len(pin) < 6 || len(pin) > 8 {
		return &failure{"pin-input", "invalid_or_unavailable_pin"}
	}
	for _, b := range pin {
		if b > 0x7f {
			return &failure{"pin-input", "invalid_or_unavailable_pin"}
		}
	}
	if err := r.ready(); err != nil {
		return err
	}
	r.wire.setStage("verify-pin")
	if err := r.client.VerifyPIN(string(pin)); err != nil {
		return &failure{"verify-pin", "pin_verification_failed"}
	}
	return r.ready()
}

func (r *run) testImport(algorithm byte) error {
	private, public, err := newImportKey(algorithm)
	if err != nil {
		return &failure{"import-fixture", "host_key_generation_failed"}
	}
	if key, ok := private.(ed25519.PrivateKey); ok {
		defer clear(key)
	}
	return r.testKey(algorithm, private, public)
}

func (r *run) outcome(err error) event {
	out := event{Type: "outcome", Status: "completed", TemporaryKey: r.tempKey, Version: r.pivVersion}
	if r.unsupported {
		out.Status = "completed_with_unsupported"
	}
	if err != nil {
		out.Status = "failed"
		var failed *failure
		if errors.As(err, &failed) {
			out.Stage, out.Reason = failed.stage, failed.reason
		} else {
			out.Stage, out.Reason = "begin-transaction", "transaction_failed"
		}
	}
	if r.trace.err != nil {
		out.Status, out.Stage, out.Reason = "failed", "trace", "trace_write_failed"
	}
	return out
}

func readSecret(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer tty.Close()
	if _, err := fmt.Fprint(tty, prompt); err != nil {
		return nil, err
	}
	input, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return input, err
}

func readManagementKey() ([]byte, error) {
	input, err := readSecret("Management key (hex, hidden): ")
	defer clear(input)
	if err != nil {
		return nil, err
	}
	if len(input) != 32 && len(input) != 48 && len(input) != 64 {
		return nil, errors.New("invalid key length")
	}
	key := make([]byte, hex.DecodedLen(len(input)))
	if _, err := hex.Decode(key, input); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

func qualifyCard(ctx context.Context, opt options, card piv.Card, t *trace, readKey, readPIN func() ([]byte, error)) event {
	wire := &tracedCard{Card: card, trace: t}
	r := run{ctx: ctx, opt: opt, wire: wire, trace: t, tempKey: noKey}
	if !wire.DirectAPDUResponses(wire) {
		return r.outcome(&failure{"card-transport", "native_responses_unproven"})
	}
	err := piv.NewClient(wire).WithTransaction(ctx, func(client *piv.Client) error {
		return r.qualify(client, readKey, readPIN)
	})
	var endErr *piv.TransactionEndError
	if errors.As(err, &endErr) {
		t.record(event{Type: "observation", Stage: "end-transaction", Status: "failed"})
		err = endErr.CallbackError
		if err == nil {
			err = &failure{"end-transaction", "transaction_failed"}
		}
	}
	return r.outcome(err)
}

func runPhysical(ctx context.Context, opt options, t *trace) (out event) {
	fail := func(stage, reason string) event {
		return event{Type: "outcome", Stage: stage, Status: "failed", Reason: reason, TemporaryKey: noKey}
	}
	mode := "read_only"
	if opt.cryptoTest {
		mode = "crypto_test"
	} else if opt.write {
		mode = "write_test"
	}
	entry := event{Type: "run", Mode: mode}
	if opt.slot != 0 {
		entry.Slot = fmt.Sprintf("%02X", byte(opt.slot))
	}
	t.record(entry)
	t.checkpoint()
	if t.err != nil {
		return fail("trace", "trace_write_failed")
	}

	pcscContext, err := pcsc.NewContext()
	if err != nil {
		return fail("pcsc-context", "context_unavailable")
	}
	defer func() {
		if err := pcscContext.Release(); err != nil {
			t.record(event{Type: "observation", Stage: "pcsc-release", Status: "failed"})
			if out.Status != "failed" {
				out.Status, out.Stage, out.Reason = "failed", "pcsc-release", "release_failed"
			}
		}
	}()

	readers, err := pcscContext.ListReaders()
	if err != nil {
		return fail("pcsc-readers", "reader_list_unavailable")
	}
	matches := 0
	for _, reader := range readers {
		if reader == opt.reader {
			matches++
		}
	}
	if matches != 1 {
		return fail("pcsc-readers", "exact_reader_unavailable_or_ambiguous")
	}
	card, err := pcscContext.Connect(opt.reader)
	if err != nil {
		return fail("pcsc-connect", "reader_or_card_unavailable")
	}
	// The context releases the one connection with the leave-card disposition.
	return qualifyCard(ctx, opt, card, t, readManagementKey, func() ([]byte, error) {
		return readSecret("Current PIV PIN (hidden): ")
	})
}

func listReaders(stdout io.Writer) error {
	pcscContext, err := pcsc.NewContext()
	if err != nil {
		return errors.New("PC/SC context unavailable")
	}
	defer pcscContext.Release()
	readers, err := pcscContext.ListReaders()
	if err != nil {
		return errors.New("PC/SC reader list unavailable")
	}
	for _, reader := range readers {
		// Quote reader strings to render control characters safely.
		if _, err := fmt.Fprintln(stdout, strconv.Quote(reader)); err != nil {
			return errors.New("could not print reader list")
		}
	}
	return nil
}

func command(args []string, stdout, stderr io.Writer) int {
	opt, err := parseOptions(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, err)
		return 2
	}
	if opt.list {
		if err := listReaders(stdout); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	file, err := os.OpenFile(opt.out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(stderr, "Could not create a new trace at --out.")
		return 1
	}
	t := &trace{encoder: json.NewEncoder(file), sync: file.Sync}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	out := runPhysical(ctx, opt, t)
	t.record(out)
	t.checkpoint()
	closeErr := file.Close()
	if t.err != nil || closeErr != nil {
		out.Status, out.Stage, out.Reason = "failed", "trace", "trace_write_failed"
	}
	if out.Status == "failed" {
		fmt.Fprintf(stderr, "Qualification failed at %s (%s). Temporary key state: %s.\n", out.Stage, out.Reason, out.TemporaryKey)
		if out.TemporaryKey != noKey {
			fmt.Fprintf(stderr, "Manual recovery may be required for retired slot %02X.\n", byte(opt.slot))
		}
		return 1
	}
	fmt.Fprintf(stdout, "Qualification %s.\n", out.Status)
	return 0
}

func main() {
	os.Exit(command(os.Args[1:], os.Stdout, os.Stderr))
}
