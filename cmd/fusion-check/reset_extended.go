package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
	"golang.org/x/term"
)

func readResetPUK(prompt io.Writer) (string, error) {
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	file, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return "", errCredentialTerminal
	}
	defer file.Close()
	if _, err = fmt.Fprint(prompt, "S12 resets every PIV slot and restores factory credentials. Current PUK > "); err != nil {
		return "", errCredentialTerminal
	}
	value, err := term.ReadPassword(int(file.Fd()))
	defer clear(value)
	fmt.Fprintln(prompt)
	if err != nil || !validPIN(string(value)) {
		return "", errCredentialTerminal
	}
	return string(value), nil
}

func (r *lifecycle) runTokenReset() error {
	r.report.Step = "full-reset-preflight"
	if !validPIN(r.cfg.Cred.PUK) {
		return qualifyFailure("SDK", "full reset requires the current PUK")
	}
	if err := r.connection(true, func(s *adapters.Session, _ *guard, _ inventoryProfile) error {
		var err error
		r.before, err = r.readSlots(s, nil, "before-full-reset", nil)
		return err
	}); err != nil {
		return err
	}
	r.report.Remaining = "POSSIBLE_PARTIAL_TOKEN_RESET"
	r.report.Step = "full-token-reset"
	if err := r.connection(true, func(s *adapters.Session, g *guard, _ inventoryProfile) error {
		if err := g.phase("reset-token"); err != nil {
			return err
		}
		s.ManagementAlgorithm = piv.AlgAES128
		s.ManagementKey = r.cfg.Cred.MGM
		return r.adapter.ResetToken(s, adapters.ResetTokenParams{PUK: r.cfg.Cred.PUK})
	}); err != nil {
		return err
	}
	defaults := safenet.NewAdapter().ResetDefaults()
	// Reset changes retry settings. Inspect fresh metadata without requiring it
	// to equal the pre-reset limits, then verify all restored credentials.
	r.state.limits = nil
	r.report.Step = "full-reset-reopen"
	if err := r.connection(false, func(s *adapters.Session, g *guard, profile inventoryProfile) error {
		if profile.Admin != "v4.00" {
			return qualifyFailure("PROFILE", "reset card profile changed")
		}
		slots, err := r.readSlots(s, nil, "after-full-reset-reopen", nil)
		if err != nil {
			return err
		}
		for _, slot := range fusionSlots {
			if !slots[slot].empty() {
				return qualifyFailure("VERIFICATION", "full reset left a populated slot")
			}
		}
		limits, err := readRetryLimits(s.Client)
		if err != nil {
			return err
		}
		if !limits.full() {
			return qualifyFailure("VERIFICATION", "full reset did not restore full counters")
		}
		if err := r.event("retry-limits", limits); err != nil {
			return err
		}
		if err := g.phase("reset-token"); err != nil {
			return err
		}
		if err := s.Client.VerifyPIN(defaults.PIN); err != nil {
			return err
		}
		if err := s.Client.ChangePUK(defaults.PUK, defaults.PUK); err != nil {
			return err
		}
		if err := s.Client.AuthenticateManagementKeyWithAlgorithm(defaults.ManagementAlgorithm, defaults.ManagementKey); err != nil {
			return err
		}
		return r.event("reset", extendedEvidence{Operation: "full-token-reset", Status: "all-slots-empty-and-default-credentials-verified", Verified: true})
	}); err != nil {
		return err
	}
	r.report.Create = pass
	r.report.Metadata = pass
	r.report.Public = pass
	r.report.Signature = na
	r.report.Certificate = na
	r.report.Cleanup = pass
	r.report.Empty = pass
	r.report.Neighbors = pass
	r.report.Remaining = "NONE"
	return nil
}

func resetObject(cmd *iso7816.Command, template uint) (uint, []byte, bool) {
	value, rest, ok := guardTLV(cmd.Data, template)
	if !ok || len(value) < 1 || len(value) > 3 {
		return 0, nil, false
	}
	var tag uint
	for _, b := range value {
		tag = tag<<8 | uint(b)
	}
	return tag, rest, true
}
func resetKnownTag(tag uint, metadata bool) bool {
	if metadata && (tag == 0xff9004 || tag == 0xff840e || tag >= 0xfff300 && tag <= 0xfff3ff) {
		return true
	}
	if metadata && (tag == 0xff8180 || tag == 0xff8181 || tag == 0xff840b) {
		return true
	}
	for _, slot := range fusionSlots {
		gen, standard, mirror := inventorySlotTags(slot)
		if metadata && (tag == gen || tag == mirror) || !metadata && (tag == standard || tag == mirror) {
			return true
		}
	}
	if tag == 0xfff30d || tag == 0xfff322 || tag == 0xfff323 {
		return true
	}
	if !metadata {
		for _, o := range piv.KnownObjects() {
			if tag == o.Tag {
				return true
			}
		}
		return tag == 0xfff30d || tag == 0xfff322 || tag == 0xfff323
	}
	return false
}
func (g *guard) allowReset(cmd *iso7816.Command) (guardAction, bool) {
	if !g.active || !g.piv {
		return guardAction{}, false
	}
	if cmd.Ins == 0xa4 {
		if cmd.P1 != 4 || cmd.P2 != 0 {
			return guardAction{}, false
		}
		if cmd.Cla == 0 && cmd.Le == 256 && bytes.Equal(cmd.Data, guardPIVAID) {
			return guardAction{kind: "select-piv"}, true
		}
		if cmd.Cla == 1 && cmd.Le == -1 && bytes.Equal(cmd.Data, guardAdminAID) {
			return guardAction{kind: "select-admin"}, true
		}
	}
	if cmd.Ins == 0xcb && cmd.P1 == 0xdf && cmd.Cla == 0x81 && len(cmd.Data) == 0 {
		return guardAction{kind: "reset-admin-read", tag: 0xdf00 | uint(cmd.P2)}, cmd.P2 == 0x30 && cmd.Le == 8 || cmd.P2 == 0x39 && cmd.Le == 4 || (cmd.P2 == 0x34 || cmd.P2 == 0x35) && cmd.Le == 256
	}
	if cmd.Ins == 0xcb && cmd.P1 == 0x3f && cmd.P2 == 0xff && cmd.Le == 256 {
		if cmd.Cla == 0x81 && g.admin {
			tag, rest, ok := resetObject(cmd, 0x4d)
			return guardAction{kind: "admin-metadata", tag: tag}, ok && len(rest) == 0 && resetKnownTag(tag, true)
		}
		if cmd.Cla == 0 {
			tag, rest, ok := resetObject(cmd, 0x5c)
			return guardAction{kind: "get-data", tag: tag}, ok && len(rest) == 0 && resetKnownTag(tag, false)
		}
	}
	if cmd.Cla != 0 {
		return guardAction{}, false
	}
	if cmd.Ins == 0x87 && cmd.P2 == byte(piv.SlotManagement) && cmd.P1 == piv.AlgAES128 && cmd.Le == 256 {
		if bytes.Equal(cmd.Data, []byte{0x7c, 2, 0x81, 0}) {
			return guardAction{kind: "mgm-challenge"}, g.mgmCount < 3 && (!g.challengeOK || g.mgmResponded)
		}
		value, rest, ok := guardTLV(cmd.Data, 0x7c)
		return guardAction{kind: "mgm-response"}, g.challengeOK && !g.mgmResponded && ok && len(rest) == 0 && exactGuardField(value, 0x82, 16)
	}
	if cmd.Ins == 0x20 {
		return guardAction{kind: "verify-pin"}, !g.pinTried && cmd.P1 == 0 && cmd.P2 == 0x80 && cmd.Le == -1 && len(cmd.Data) == 8
	}
	if cmd.Ins == 0x2c {
		return guardAction{kind: "reset-pin"}, g.mgmOK && g.resetPINCtr == 0 && cmd.P1 == 0 && cmd.P2 == 0x80 && cmd.Le == -1 && len(cmd.Data) == 16 && bytes.Equal(cmd.Data[8:], []byte{'1', '2', '3', '4', '5', '6', 0xff, 0xff})
	}
	if cmd.Ins == 0x24 {
		return guardAction{kind: "reset-puk"}, g.resetPUKCtr == 0 && cmd.P1 == 0 && cmd.P2 == 0x81 && cmd.Le == -1 && len(cmd.Data) == 16 && bytes.Equal(cmd.Data[8:], []byte("12345678"))
	}
	if cmd.Ins == 0xdb && cmd.P1 == 0x3f && cmd.P2 == 0xff && cmd.Le == 256 && g.mgmOK {
		tag, value, ok := resetObject(cmd, 0x5c)
		if !ok {
			return guardAction{}, false
		}
		if tag == 0xff840b {
			defaults := safenet.NewAdapter().ResetDefaults()
			inner := append([]byte{0x80, 1, piv.AlgAES128}, iso7816.EncodeTLV(0x90, defaults.ManagementKey)...)
			return guardAction{kind: "reset-mgm"}, g.resetMGMCtr == 0 && bytes.Equal(value, iso7816.EncodeTLV(0x7f4a, inner))
		}
		template := uint(0x53)
		if len(value) > 0 && value[0] == 0x7f {
			if bytes.Equal(value, iso7816.EncodeTLV(0x7f48, nil)) {
				template = 0x7f48
			} else {
				template = 0x7f49
			}
		}
		key := guardWriteKey{tag, template}
		allowedTag := resetPublicTag(tag)
		if template != 0x53 {
			allowedTag = false
			for _, slot := range fusionSlots {
				gen, _, _ := inventorySlotTags(slot)
				if gen == tag {
					allowedTag = true
					break
				}
			}
		}
		allowed := allowedTag && bytes.Equal(value, iso7816.EncodeTLV(template, nil)) && !g.writesTried[key]
		return guardAction{kind: "put-data", tag: tag, template: template, emptyClear: template == 0x53, write: key}, allowed
	}
	return guardAction{}, false
}

func resetPublicTag(tag uint) bool {
	for _, slot := range fusionSlots {
		_, standard, mirror := inventorySlotTags(slot)
		if tag == standard || tag == mirror {
			return true
		}
	}
	for _, o := range piv.KnownObjects() {
		if tag == o.Tag {
			return true
		}
	}
	return tag == 0xfff30d || tag == 0xfff322 || tag == 0xfff323
}
