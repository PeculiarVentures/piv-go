package main

import (
	"bytes"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const guardChunkSize = 216

var (
	guardPIVAID   = []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}
	guardAdminAID = []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 2, 0}
)

type guardSlot struct {
	generation, standard, mirror uint
}

func guardSlotTags(slot piv.Slot) guardSlot {
	if _, err := piv.ObjectIDForSlot(slot); err != nil {
		return guardSlot{}
	}
	generation, standard, mirror := inventorySlotTags(slot)
	return guardSlot{generation, standard, mirror}
}

func (g *guard) validPhase(name string) bool {
	if name == "reset-token" {
		return g.tc.Mode == "reset-token"
	}
	if guardSlotTags(g.tc.Slot).generation == 0 || guardAlgorithmSize(g.tc.Alg) == 0 {
		return false
	}
	switch name {
	case "import":
		return !g.tc.Generate && g.tc.Alg != piv.AlgRSA1024
	case "generate":
		return g.tc.Generate && !piv.IsRetiredSlot(g.tc.Slot) && g.tc.Alg != piv.AlgRSA3072
	case "install", "renew", "remove-cert":
		return g.tc.Certificates
	case "reset-slot":
		return g.tc.ResetSlot
	case "delete":
		return !g.tc.ResetSlot
	case "sign":
		return true
	case "agreement":
		return g.tc.Mode == "agreement"
	case "direct-generate":
		return g.tc.Mode == "direct-generate"
	case "reset-token":
		return g.tc.Mode == "reset-token"
	default:
		return false
	}
}

type guardAction struct {
	kind                                string
	tag, template, component            uint
	chained, intermediate, continuation bool
	emptyClear, clearProof              bool
	write                               guardWriteKey
}

func (a guardAction) credential() bool {
	return a.kind == "mgm-challenge" || a.kind == "mgm-response" || a.kind == "verify-pin" || a.kind == "reset-pin" || a.kind == "reset-puk" || a.kind == "reset-mgm"
}

func (a guardAction) critical() bool {
	return a.credential() || a.kind == "put-data" || a.kind == "generate" || a.kind == "sign" || a.kind == "agreement"
}

func (g *guard) allow(cmd *iso7816.Command) (guardAction, bool) {
	if p := g.response; p != nil {
		if cmd.Cla != 0 || cmd.Ins != 0xC0 || cmd.P1 != 0 || cmd.P2 != 0 ||
			len(cmd.Data) != 0 || cmd.Le != p.le || p.count > 1024 {
			return guardAction{}, false
		}
		action := p.guardAction
		action.continuation = true
		return action, true
	}
	if g.pendingClear != 0 {
		action, ok := g.allowRead(cmd)
		if g.name == "reset-token" {
			action, ok = g.allowReset(cmd)
		}
		action.clearProof = true
		return action, ok && action.kind == "get-data" && action.tag == g.pendingClear
	}
	if g.name == "reset-token" {
		return g.allowReset(cmd)
	}
	if g.challengeOK && !g.mgmResponded {
		if cmd.Cla == 0 && cmd.Ins == 0x87 && cmd.P2 == byte(piv.SlotManagement) {
			return g.allowMGM(cmd)
		}
		return guardAction{}, false
	}
	if cmd.Cla == 0x10 || g.chain != nil {
		return g.allowChain(cmd)
	}
	if action, ok := g.allowRead(cmd); ok {
		return action, true
	}
	if !g.active || !g.piv || cmd.Cla != 0 || g.name == "read" {
		return guardAction{}, false
	}
	switch cmd.Ins {
	case 0x20:
		return guardAction{kind: "verify-pin"}, (g.name == "sign" || g.name == "agreement") && !g.pinTried &&
			cmd.P1 == 0 && cmd.P2 == byte(piv.PINTypeCard) && cmd.Le == -1 &&
			len(cmd.Data) == 8 && cmd.Data[0] != 0xff
	case 0x87:
		if cmd.P2 == byte(piv.SlotManagement) {
			return g.allowMGM(cmd)
		}
		if g.name == "agreement" {
			return g.allowAgreement(cmd)
		}
		return g.allowSign(cmd, cmd.Data, true)
	case 0xDB:
		return g.allowWrite(cmd, cmd.Data, true)
	case 0x47:
		return guardAction{kind: "generate", template: 0xAC, component: 0x80},
			(g.name == "generate" && g.writeIndex == len(g.writes)-1 || g.name == "direct-generate") && g.mgmOK && !g.generated &&
				cmd.P1 == 0 && cmd.P2 == byte(g.tc.Slot) && cmd.Le == 256 &&
				bytes.Equal(cmd.Data, []byte{0xAC, 3, 0x80, 1, g.tc.Alg})
	}
	return guardAction{}, false
}

func (g *guard) allowRead(cmd *iso7816.Command) (guardAction, bool) {
	switch cmd.Ins {
	case 0xA4:
		if cmd.P1 != 4 || cmd.P2 != 0 {
			break
		}
		switch cmd.Cla {
		case 0:
			ok := cmd.Le == 256 && bytes.Equal(cmd.Data, guardPIVAID)
			// Reselecting PIV can invalidate management or PIN authentication.
			if g.name != "read" && (g.mgmCount != 0 || g.pinTried) {
				ok = false
			}
			return guardAction{kind: "select-piv"}, ok
		case 1:
			return guardAction{kind: "select-admin"}, cmd.Le == -1 && bytes.Equal(cmd.Data, guardAdminAID)
		case 2:
			return guardAction{kind: "select-vendor"}, g.name == "read" && cmd.Le == -1 && len(cmd.Data) == 0
		}
	case 0xCA:
		return guardAction{kind: "read-serial", tag: 0x0104}, g.name == "read" && g.vendor &&
			cmd.Cla == 0x82 && cmd.P1 == 1 && cmd.P2 == 4 && cmd.Le == 256 && len(cmd.Data) == 0
	case 0xCB:
		if cmd.Cla == 0x81 && g.admin && cmd.P1 == 0xDF && cmd.P2 == 0x30 && cmd.Le == 8 && len(cmd.Data) == 0 {
			return guardAction{kind: "admin-version", tag: 0xDF30}, true
		}
		if cmd.P1 != 0x3f || cmd.P2 != 0xff {
			break
		}
		if cmd.Cla == 0 && g.piv {
			tag, rest, ok := guardObject(cmd.Data, 0x5C)
			return guardAction{kind: "get-data", tag: tag}, ok && len(rest) == 0 &&
				(tag == 0x5FFF12 && cmd.Le == 5 || cmd.Le == 256 && g.readTarget(tag, false))
		}
		if cmd.Cla == 0x81 && g.admin && cmd.Le == 256 {
			tag, rest, ok := guardObject(cmd.Data, 0x4D)
			return guardAction{kind: "admin-metadata", tag: tag}, ok && len(rest) == 0 &&
				(g.readTarget(tag, true) || g.name == "read" && (tag == 0xFF8180 || tag == 0xFF840B))
		}
	}
	return guardAction{}, false
}

func (g *guard) readTarget(tag uint, metadata bool) bool {
	matches := func(slot piv.Slot) bool {
		t := guardSlotTags(slot)
		if metadata {
			return tag == t.generation
		}
		return tag == t.standard || tag == t.mirror
	}
	if g.name != "read" {
		return matches(g.tc.Slot)
	}
	for _, slot := range fusionSlots {
		if matches(slot) {
			return true
		}
	}
	return false
}

func (g *guard) allowMGM(cmd *iso7816.Command) (guardAction, bool) {
	if !g.active || !g.piv || g.name == "read" || (g.name == "sign" || g.name == "agreement") || cmd.P1 != piv.AlgAES128 || cmd.Le != 256 {
		return guardAction{}, false
	}
	if g.mgmCount == 0 {
		return guardAction{kind: "mgm-challenge"}, bytes.Equal(cmd.Data, []byte{0x7C, 2, 0x81, 0})
	}
	data, rest, ok := guardTLV(cmd.Data, 0x7C)
	return guardAction{kind: "mgm-response"}, g.challengeOK && !g.mgmResponded &&
		ok && len(rest) == 0 && exactGuardField(data, 0x82, 16)
}

func (g *guard) allowChain(cmd *iso7816.Command) (guardAction, bool) {
	if !g.active || !g.piv || g.name == "read" {
		return guardAction{}, false
	}
	var complete bool
	switch cmd.Cla {
	case 0x10:
		if cmd.Le != -1 || len(cmd.Data) != guardChunkSize {
			return guardAction{}, false
		}
	case 0:
		complete = true
		if g.chain == nil || cmd.Le != 256 || len(cmd.Data) == 0 || len(cmd.Data) > guardChunkSize {
			return guardAction{}, false
		}
	default:
		return guardAction{}, false
	}
	header := [3]byte{cmd.Ins, cmd.P1, cmd.P2}
	if g.chain != nil && g.chain.header != header {
		return guardAction{}, false
	}
	data := cmd.Data
	if g.chain != nil {
		data = append(g.chain.data, cmd.Data...)
	}
	var action guardAction
	var ok bool
	switch cmd.Ins {
	case 0xDB:
		action, ok = g.allowWrite(cmd, data, complete)
	case 0x87:
		if g.tc.Alg == piv.AlgRSA2048 || g.tc.Alg == piv.AlgRSA3072 {
			action, ok = g.allowSign(cmd, data, complete)
		}
	}
	if !ok || complete && len(data) <= 255 {
		return guardAction{}, false
	}
	action.chained, action.intermediate = true, !complete
	if complete {
		g.chain = nil
	} else {
		g.chain = &guardChain{header, data}
	}
	return action, true
}

func guardAlgorithmSize(algorithm byte) int {
	switch algorithm {
	case piv.AlgECCP256:
		return 32
	case piv.AlgECCP384:
		return 48
	case piv.AlgRSA1024:
		return 128
	case piv.AlgRSA2048:
		return 256
	case piv.AlgRSA3072:
		return 384
	default:
		return 0
	}
}

// guardPrefix checks a canonical BER header even when the SDK has sent only
// the first fragment of its value.
func guardPrefix(data []byte, tag uint) (value []byte, length int, ok bool) {
	tagBytes := iso7816.EncodeTag(tag)
	if !bytes.HasPrefix(data, tagBytes) || len(data) <= len(tagBytes) {
		return nil, 0, false
	}
	value = data[len(tagBytes)+1:]
	switch length = int(data[len(tagBytes)]); length {
	case 0x81:
		if len(value) < 1 || value[0] < 0x80 {
			return nil, 0, false
		}
		return value[1:], int(value[0]), true
	case 0x82:
		if len(value) < 2 || value[0] == 0 {
			return nil, 0, false
		}
		return value[2:], int(value[0])<<8 | int(value[1]), true
	default:
		return value, length, length < 0x80
	}
}

func guardTLV(data []byte, tag uint) (value, rest []byte, ok bool) {
	value, count, ok := guardPrefix(data, tag)
	if !ok || len(value) < count {
		return nil, nil, false
	}
	return value[:count], value[count:], true
}

func exactGuardField(data []byte, tag uint, length int) bool {
	value, rest, ok := guardTLV(data, tag)
	return ok && len(rest) == 0 && len(value) == length
}

func guardObject(data []byte, template uint) (tag uint, rest []byte, ok bool) {
	tagBytes, rest, ok := guardTLV(data, template)
	if !ok || len(tagBytes) != 3 {
		return 0, nil, false
	}
	return uint(tagBytes[0])<<16 | uint(tagBytes[1])<<8 | uint(tagBytes[2]), rest, true
}
