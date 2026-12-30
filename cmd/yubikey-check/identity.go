package main

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var managementAID = []byte{0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17}

func (r *runner) identity() (uint32, error) {
	version, err := yubikey.NewAdapter().PIVVersion(r.session())
	if err != nil || version != r.opt.firmware {
		return 0, errIdentity
	}
	res, err := r.client.ExecuteSingle(&iso7816.Command{Ins: 0xf8, Le: 256})
	if err != nil || !res.IsSuccess() || len(res.Data) != 4 {
		return 0, errIdentity
	}
	serial := binary.BigEndian.Uint32(res.Data)
	if serial == 0 {
		return 0, errIdentity
	}
	return serial, nil
}

func (r *runner) managementInfo() (yubikey.DeviceInfo, error) {
	var info yubikey.DeviceInfo
	selected, err := r.client.ExecuteChecked(&iso7816.Command{Ins: 0xa4, P1: 4, Data: managementAID, Le: 256})
	if err != nil {
		return info, err
	}
	var pages [][]byte
	for page := 0; page < 8; page++ {
		resp, err := r.client.ExecuteChecked(&iso7816.Command{Ins: 0x1d, P1: byte(page), Le: -1})
		if err != nil || len(resp.Data) == 0 || int(resp.Data[0]) != len(resp.Data)-1 {
			return info, errIdentity
		}
		data := resp.Data[1:]
		tags, err := fields(data)
		if err != nil {
			return info, errIdentity
		}
		pages = append(pages, data)
		more, ok := tags[0x10]
		if !ok || bytes.Equal(more, []byte{0}) {
			if err := r.client.Select(); err != nil {
				return info, err
			}
			return yubikey.ParseDeviceInfo(pages, selected.Data)
		}
		if !bytes.Equal(more, []byte{1}) {
			return info, errIdentity
		}
	}
	return info, errIdentity
}

// Reject duplicate tags rather than relying on the order in which they appear.
func fields(data []byte) (map[uint][]byte, error) {
	tags, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, err
	}
	result := make(map[uint][]byte)
	for _, tag := range tags {
		if _, exists := result[tag.Tag]; exists {
			return nil, errUncertain
		}
		result[tag.Tag] = tag.Value
	}
	return result, nil
}

func (r *runner) metadata(ref byte) (map[uint][]byte, error) {
	res, err := r.client.ExecuteChecked(&iso7816.Command{Ins: 0xf7, P2: ref, Le: -1})
	if err != nil {
		return nil, err
	}
	return fields(res.Data)
}

func (r *runner) inventory() error {
	if err := r.reconnect(false); err != nil {
		return err
	}
	otp, err := yubikey.NewAdapter().OTPStatusVersion(r.session())
	if err != nil || otp != r.opt.firmware {
		return errIdentity
	}
	info, err := r.managementInfo()
	if err != nil || len(info.FieldErrors) > 0 || info.FirmwareVersion != r.opt.firmware || info.Model() != "YubiKey 5C NFC" ||
		!info.HasSerial || info.Serial != r.serial || info.FormFactor != 3 || info.PINComplexity || info.USBSupported&0x10 == 0 || info.NFCSupported&0x10 == 0 ||
		!allZero(info.FIPSApproved) || !allZero(info.FIPSCapable) {
		return errIdentity
	}
	if r.opt.firmware == "5.7.4" && (len(info.FIPSApproved) == 0 || len(info.FIPSCapable) == 0) {
		return errIdentity
	}
	occ, err := r.client.ExecuteSingle(&iso7816.Command{Ins: 0xf7, P2: 0x96, Le: -1})
	if err != nil || len(occ.Data) != 0 || occ.StatusWord() != 0x6a88 {
		return errIdentity
	}
	r.inventoryVerified = true
	if err := r.observe("identity", map[string]any{"model": info.Model(), "firmware": info.FirmwareVersion, "source": info.FirmwareSource, "piv": r.opt.firmware, "otp": otp, "form_factor": info.FormFactor, "fips": false, "interface": "CCID"}); err != nil {
		return err
	}
	for _, ref := range []byte{0x80, 0x81, 0x9b} {
		tags, err := r.metadata(ref)
		if err != nil {
			return err
		}
		defaults := bytes.Equal(tags[5], []byte{1})
		observation := map[string]any{"reference": fmt.Sprintf("%02X", ref), "factory": defaults}
		if ref == 0x9b {
			if len(tags[1]) != 1 {
				return errIdentity
			}
			r.mgmAlg = tags[1][0]
			observation["algorithm"] = fmt.Sprintf("%02X", r.mgmAlg)
			if len(tags[2]) == 2 {
				observation["touch"] = tags[2][1]
			}
		} else {
			attempts := tags[6]
			if len(attempts) != 2 || attempts[0] == 0 || attempts[1] > attempts[0] {
				return errUncertain
			}
			observation["limit"], observation["left"] = attempts[0], attempts[1]
			if attempts[1] != attempts[0] && r.opt.stage != "S0" {
				return errCredential
			}
		}
		if err := r.observe("credential-metadata", observation); err != nil {
			return err
		}
		if r.opt.stage == "S6" && !defaults {
			return errCredential
		}
	}
	slots := []piv.Slot{r.primary, r.retired}
	if r.opt.stage == "S6" || r.opt.stage == "S0" {
		slots = []piv.Slot{0x9a, 0x9c, 0x9d, 0x9e}
		for slot := piv.Slot(0x82); slot <= 0x95; slot++ {
			slots = append(slots, slot)
		}
	}
	for _, slot := range slots {
		err := r.empty(slot)
		if err != nil && (err != errOccupied || r.opt.stage != "S0") {
			return err
		}
		if err := r.observe("slot", map[string]any{"slot": slot.String(), "empty": err == nil}); err != nil {
			return err
		}
	}
	r.current.Metadata = "PASS"
	return nil
}
func allZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}
