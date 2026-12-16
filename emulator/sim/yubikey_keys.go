package sim

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"maps"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func yubiKeySlotMetadata(slot profile.Slot, reference piv.Slot) (modelResponse, error) {
	resp := modelResponse{SW: iso7816.SwReferencedDataNotFound, Selector: reference.String()}
	if slot.PrivateKey != "present" {
		return resp, nil
	}
	template, rest, err := iso7816.ParseTLV(slot.PublicKey)
	if err != nil || len(rest) != 0 || template.Tag != 0x7f49 {
		return modelResponse{}, ErrUnmodeled
	}
	resp.Data = []byte{0x01, 1, slot.Algorithm, 0x02, 2, slot.PINPolicy, slot.TouchPolicy, 0x03, 1, 1}
	resp.Data = append(resp.Data, iso7816.EncodeTLV(0x04, template.Value)...)
	resp.SW = swOK
	return resp, nil
}

func yubiKeyGenerateKey(p profile.Profile, state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	reference := piv.Slot(cmd.P2)
	resp := modelResponse{SW: iso7816.SwIncorrectP1P2, Selector: reference.String()}
	if _, ok := state.Slots[cmd.P2]; cmd.P1 != 0 || !ok {
		return resp, nil
	}
	if !session.mgm {
		resp.SW = swSecurityStatus
		return resp, nil
	}
	algorithm, pinPolicy, touchPolicy, ok := yubiKeyGenerationParameters(reference, cmd.Data)
	if !ok || !slices.Contains(p.YubiKeyAlgorithms, algorithm) {
		resp.SW = swWrongData
		return resp, nil
	}
	template, err := generateYubiKeyPublicTemplate(algorithm)
	if err != nil {
		return modelResponse{}, err
	}
	state.Slots = maps.Clone(state.Slots)
	state.Slots[cmd.P2] = profile.Slot{
		PrivateKey: "present", Algorithm: algorithm, PublicKey: template,
		PINPolicy: pinPolicy, TouchPolicy: touchPolicy,
	}
	resp.Data = template
	resp.SW = swOK
	return resp, nil
}

func yubiKeyGenerationParameters(reference piv.Slot, data []byte) (algorithm, pin, touch byte, ok bool) {
	inner, ok := profile.FixedTLV(data, 0xac)
	if !ok || len(inner) > 9 {
		return 0, 0, 0, false
	}
	fields, err := iso7816.ParseAllTLV(inner)
	if err != nil || len(inner) != 3*len(fields) {
		return 0, 0, 0, false
	}
	values := make(map[uint]byte, len(fields))
	for _, field := range fields {
		if len(field.Value) != 1 {
			return 0, 0, 0, false
		}
		if _, duplicate := values[field.Tag]; duplicate {
			return 0, 0, 0, false
		}
		switch field.Tag {
		case 0x80:
		case piv.TagPinPolicy, piv.TagTouchPolicy:
			if field.Value[0] > 3 {
				return 0, 0, 0, false
			}
		default:
			return 0, 0, 0, false
		}
		values[field.Tag] = field.Value[0]
	}
	algorithm, ok = values[0x80]
	if !ok {
		return 0, 0, 0, false
	}
	pin, touch = values[piv.TagPinPolicy], values[piv.TagTouchPolicy]
	if pin == piv.PinPolicyDefault {
		switch reference {
		case piv.SlotSignature:
			pin = piv.PinPolicyAlways
		case piv.SlotCardAuth:
			pin = piv.PinPolicyNever
		default:
			pin = piv.PinPolicyOnce
		}
	}
	if touch == piv.TouchPolicyDefault {
		touch = piv.TouchPolicyNever
	}
	return algorithm, pin, touch, true
}

func yubiKeyDeleteKey(state *profile.State, session *cardSession, cmd apdu.Command) modelResponse {
	resp := modelResponse{Selector: piv.Slot(cmd.P2).String()}
	slot, ok := state.Slots[cmd.P2]
	switch {
	case !ok:
		resp.SW = iso7816.SwIncorrectP1P2
	case !session.mgm:
		resp.SW = swSecurityStatus
	case len(cmd.Data) != 0 || cmd.HasLe:
		resp.SW = swWrongLength
	case slot.PrivateKey != "present":
		resp.SW = iso7816.SwReferencedDataNotFound
	default:
		state.Slots = maps.Clone(state.Slots)
		state.Slots[cmd.P2] = profile.Slot{PrivateKey: profile.Absent}
		resp.SW = swOK
	}
	return resp
}

func generateYubiKeyPublicTemplate(algorithm byte) ([]byte, error) {
	key, err := generateYubiKeyPublicKey(algorithm)
	if err != nil {
		return nil, fmt.Errorf("generate emulator public key: %w", err)
	}
	object, err := piv.EncodePublicKeyObject(algorithm, key)
	if err != nil {
		return nil, err
	}
	// The standalone object embeds the same public template used by GENERATE.
	inner, ok := profile.FixedTLV(object, 0x53)
	if !ok {
		return nil, fmt.Errorf("invalid generated emulator public object")
	}
	fields, err := iso7816.ParseAllTLV(inner)
	if err != nil {
		return nil, err
	}
	template := iso7816.FindTag(fields, 0x7f49)
	if template == nil {
		return nil, fmt.Errorf("generated emulator public object missing public key template")
	}
	return iso7816.EncodeTLV(template.Tag, template.Value), nil
}

// generateYubiKeyPublicKey only returns public material. The emulator models
// key presence and metadata without retaining the generated private key.
func generateYubiKeyPublicKey(algorithm byte) (crypto.PublicKey, error) {
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072, piv.AlgRSA4096:
		bits := map[byte]int{piv.AlgRSA1024: 1024, piv.AlgRSA2048: 2048, piv.AlgRSA3072: 3072, piv.AlgRSA4096: 4096}[algorithm]
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, err
		}
		return key.Public(), nil
	case piv.AlgECCP256, piv.AlgECCP384:
		curve := elliptic.P256()
		if algorithm == piv.AlgECCP384 {
			curve = elliptic.P384()
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, err
		}
		return key.Public(), nil
	case piv.AlgEd25519:
		key, _, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case piv.AlgX25519:
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return key.PublicKey(), nil
	default:
		return nil, fmt.Errorf("unsupported emulator key algorithm 0x%02X", algorithm)
	}
}
