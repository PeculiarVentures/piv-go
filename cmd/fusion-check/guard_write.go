package main

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"

	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/internal/rsascheme"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (g *guard) allowSign(cmd *iso7816.Command, data []byte, complete bool) (guardAction, bool) {
	action := guardAction{kind: "sign", template: 0x7C, component: 0x81}
	if g.name != "sign" || !g.pinOK || g.signed || cmd.P1 != g.tc.Alg || cmd.P2 != byte(g.tc.Slot) ||
		complete && cmd.Le != 256 {
		return action, false
	}
	width := guardAlgorithmSize(g.tc.Alg)
	if width < 128 {
		challenge, rest, ok := guardTLV(data, 0x7C)
		return action, complete && ok && len(rest) == 0 && bytes.HasPrefix(challenge, []byte{0x82, 0}) &&
			exactGuardField(challenge[2:], 0x81, width)
	}
	padded, err := rsascheme.EncodePKCS1v15(width, crypto.SHA256, make([]byte, sha256.Size))
	if err != nil {
		return action, false
	}
	expected := iso7816.EncodeTLV(0x7C, append([]byte{0x82, 0}, iso7816.EncodeTLV(0x81, padded)...))
	prefix := expected[:len(expected)-sha256.Size]
	if len(data) <= len(prefix) {
		return action, !complete && bytes.HasPrefix(prefix, data)
	}
	return action, bytes.HasPrefix(data, prefix) && (complete && len(data) == len(expected) || !complete && len(data) < len(expected))
}

type guardWriteKey struct {
	tag, template uint
}

type guardWrite struct {
	guardWriteKey
	component uint
	width     int
	value     []byte
	public    uint // A public-object inner tag. Zero denotes an empty object.
}

func (g *guard) plannedWrites() []guardWrite {
	target := guardSlotTags(g.tc.Slot)
	keyComponent := func(template, component uint, width int, value []byte) guardWrite {
		return guardWrite{guardWriteKey{target.generation, template}, component, width, value, 0}
	}
	public := guardWrite{guardWriteKey: guardWriteKey{target.mirror, 0x53}, public: 0x7F49}
	var writes []guardWrite
	if g.tc.Alg == piv.AlgECCP256 || g.tc.Alg == piv.AlgECCP384 && g.name == "import" {
		parameters := internalutil.SafeNetP256Parameters()
		if g.tc.Alg == piv.AlgECCP384 {
			parameters = internalutil.SafeNetP384Parameters()
		}
		for _, parameter := range parameters {
			writes = append(writes, keyComponent(0x7F49, parameter.Tag, len(parameter.Value), parameter.Value))
		}
	}
	if g.name == "generate" {
		return append(writes, guardWrite{guardWriteKey: guardWriteKey{target.mirror, 0x53}},
			guardWrite{guardWriteKey: guardWriteKey{target.standard, 0x53}}, public)
	}
	if g.name != "import" {
		return nil
	}
	width := guardAlgorithmSize(g.tc.Alg)
	if width < 128 {
		return append(writes, keyComponent(0x7F49, 0x86, width*2+1, nil),
			keyComponent(0x7F48, 0x90, width, nil), public)
	}
	for component := uint(0x92); component <= 0x96; component++ {
		writes = append(writes, keyComponent(0x7F48, component, width/2, nil))
	}
	return append(writes, keyComponent(0x7F49, 0x81, width, nil),
		keyComponent(0x7F49, 0x82, 3, []byte{1, 0, 1}), public)
}

func (g *guard) allowWrite(cmd *iso7816.Command, data []byte, complete bool) (guardAction, bool) {
	action := guardAction{kind: "put-data"}
	if !g.mgmOK || cmd.P1 != 0x3f || cmd.P2 != 0xff || complete && cmd.Le != 256 || len(data) > 4096 {
		return action, false
	}
	tag, payload, ok := guardObject(data, 0x5C)
	if !ok {
		return action, false
	}

	var rule guardWrite
	if len(g.writes) != 0 {
		if g.writeIndex >= len(g.writes) || g.name == "generate" && g.writeIndex == len(g.writes)-1 && !g.generated {
			return action, false
		}
		rule = g.writes[g.writeIndex]
	} else {
		rule, ok = g.variableWrite(tag, payload)
		if !ok || g.writesTried[rule.guardWriteKey] {
			return action, false
		}
	}
	action.tag, action.template, action.component = rule.tag, rule.template, rule.component
	if rule.public != 0 {
		action.component = rule.public
	}
	action.write = rule.guardWriteKey
	action.emptyClear = rule.template == 0x53 && rule.public == 0
	return action, rule.tag == tag && rule.matches(payload, g.tc.Alg, complete, len(g.writes) == 0)
}

func (g *guard) variableWrite(tag uint, data []byte) (guardWrite, bool) {
	target := guardSlotTags(g.tc.Slot)
	clear := bytes.Equal(data, []byte{0x53, 0})
	rule := guardWrite{guardWriteKey: guardWriteKey{tag, 0x53}}
	switch g.name {
	case "delete", "reset-slot":
		private := guardWriteKey{target.generation, 0x7F48}
		if !g.writesTried[private] {
			if tag == target.standard || tag == target.mirror {
				return rule, clear
			}
			return guardWrite{guardWriteKey: private}, tag == target.generation
		}
		return guardWrite{guardWriteKey: guardWriteKey{target.generation, 0x7F49}}, tag == target.generation
	case "install", "renew", "remove-cert":
		if tag == target.standard {
			if g.name != "remove-cert" {
				rule.public = 0x70
			}
			return rule, true
		}
		if tag == target.mirror && !clear {
			rule.public = 0x7F49
		}
		return rule, tag == target.mirror
	}
	return guardWrite{}, false
}

func (rule guardWrite) matches(data []byte, algorithm byte, complete, certificatePhase bool) bool {
	if rule.component != 0 {
		value := rule.value
		if value == nil {
			value = make([]byte, rule.width)
			if rule.component == 0x86 {
				value[0] = 4
			}
		}
		fields := append([]byte{0x80, 1, algorithm}, iso7816.EncodeTLV(rule.component, value)...)
		expected := iso7816.EncodeTLV(rule.template, fields)
		prefix := expected
		if rule.value == nil {
			prefix = expected[:len(expected)-rule.width]
			if rule.component == 0x86 {
				prefix = expected[:len(prefix)+1]
			}
		}
		if complete {
			return len(data) == len(expected) && bytes.HasPrefix(data, prefix)
		}
		return len(data) < len(expected) &&
			(bytes.HasPrefix(prefix, data) || bytes.HasPrefix(data, prefix))
	}
	if rule.public == 0 {
		return complete && exactGuardField(data, rule.template, 0)
	}
	fields, length, ok := guardPrefix(data, rule.template)
	if !ok || length > 4096 {
		return false
	}
	_, innerLength, ok := guardPrefix(fields, rule.public)
	if !ok || innerLength == 0 || innerLength >= length {
		return false
	}
	if !complete {
		return len(fields) < length
	}
	return len(fields) == length && guardPublicValue(fields, rule.public, algorithm, certificatePhase)
}

func guardPublicValue(fields []byte, kind uint, algorithm byte, certificatePhase bool) bool {
	value, suffix, ok := guardTLV(fields, kind)
	if !ok {
		return false
	}
	switch kind {
	case 0x70:
		cert, err := x509.ParseCertificate(value)
		if err != nil {
			return false
		}
		actual, err := piv.PublicKeyAlgorithm(cert.PublicKey)
		if err != nil || actual != algorithm {
			return false
		}
	case 0x7F49:
		width := guardAlgorithmSize(algorithm)
		if width < 128 {
			point, rest, ok := guardTLV(value, 0x86)
			if !ok || len(rest) != 0 || len(point) != 1+2*width || point[0] != 4 {
				return false
			}
		} else {
			modulus, rest, ok := guardTLV(value, 0x81)
			exponent, trailing, valid := guardTLV(rest, 0x82)
			if !ok || !valid || len(modulus) != width || len(exponent) == 0 || len(exponent) > 4 || len(trailing) != 0 {
				return false
			}
		}
		if certificatePhase {
			// The adapter can move a managed template or store an explicitly
			// marked public key recovered from the certificate being removed.
			switch {
			case bytes.HasPrefix(suffix, []byte{0x80, 1, algorithm}):
				suffix = suffix[3:]
			case len(suffix) != 0 && suffix[0] == 0x82:
				marker, rest, ok := guardTLV(suffix, 0x82)
				if !ok || !bytes.Equal(marker, append([]byte("piv-go:public-key:cert:1"), algorithm)) {
					return false
				}
				suffix = rest
			}
		}
	}
	return bytes.Equal(suffix, []byte{0x71, 1, 0, 0xFE, 0})
}
