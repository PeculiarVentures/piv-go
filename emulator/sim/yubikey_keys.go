package sim

import (
	"crypto"
	"fmt"
	"maps"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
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
	origin := byte(1) // Generated on the card.
	if slot.Imported {
		origin = 2
	}
	resp.Data = []byte{0x01, 1, slot.Algorithm, 0x02, 2, slot.PINPolicy, slot.TouchPolicy, 0x03, 1, origin}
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
	key, err := cardcrypto.Generate(profile.YubiKeyCryptoAlgorithm(algorithm))
	if err != nil {
		return modelResponse{}, err
	}
	slot := profile.Slot{Algorithm: algorithm, PINPolicy: pinPolicy, TouchPolicy: touchPolicy}
	template, err := yubiKeyInstallKey(p, state, reference, slot, key)
	if err != nil {
		return modelResponse{}, err
	}
	resp.Data = template
	resp.SW = swOK
	return resp, nil
}

func yubiKeyImportKey(p profile.Profile, state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	reference := piv.Slot(cmd.P2)
	resp := modelResponse{SW: iso7816.SwIncorrectP1P2, Selector: reference.String()}
	if _, ok := state.Slots[cmd.P2]; cmd.P1 != piv.AlgECCP256 || !ok {
		return resp, nil
	}
	if !session.mgm {
		resp.SW = swSecurityStatus
		return resp, nil
	}
	if cmd.HasLe {
		resp.SW = swWrongLength
		return resp, nil
	}
	const scalarTLVSize = 34 // Tag 06, one length byte and a 32-byte scalar.
	resp.SW = swWrongData
	if len(cmd.Data) < scalarTLVSize || len(cmd.Data) > scalarTLVSize+6 {
		return resp, nil
	}
	scalar, ok := profile.FixedTLV(cmd.Data[:scalarTLVSize], 0x06)
	if !ok {
		return resp, nil
	}
	fields, ok := yubiKeyKeyAttributes(cmd.Data[scalarTLVSize:])
	if _, algorithmTag := fields[0x80]; !ok || algorithmTag {
		return resp, nil
	}
	key, err := cardcrypto.ImportP256(scalar)
	if err != nil {
		return resp, nil
	}
	pin, touch := yubiKeyPolicies(reference, fields)
	slot := profile.Slot{Algorithm: cmd.P1, PINPolicy: pin, TouchPolicy: touch, Imported: true}
	if _, err := yubiKeyInstallKey(p, state, reference, slot, key); err != nil {
		return modelResponse{}, err
	}
	resp.SW = swOK
	return resp, nil
}

func yubiKeyInstallKey(p profile.Profile, state *profile.State, reference piv.Slot, slot profile.Slot, key cardcrypto.Key) ([]byte, error) {
	template, err := yubiKeyPublicTemplate(slot.Algorithm, key.Public())
	if err != nil {
		return nil, err
	}
	slot.PrivateKey = "present"
	slot.PublicKey = template
	if slices.Contains(p.SigningAlgorithms, slot.Algorithm) {
		slot.PrivateKeyPKCS8, err = key.MarshalPKCS8()
		if err != nil {
			return nil, err
		}
	}
	state.Slots = maps.Clone(state.Slots)
	state.Slots[byte(reference)] = slot
	return template, nil
}

func yubiKeyGenerationParameters(reference piv.Slot, data []byte) (algorithm, pin, touch byte, ok bool) {
	inner, ok := profile.FixedTLV(data, 0xac)
	if !ok || len(inner) > 9 {
		return 0, 0, 0, false
	}
	fields, ok := yubiKeyKeyAttributes(inner)
	if !ok {
		return 0, 0, 0, false
	}
	algorithm, ok = fields[0x80]
	if !ok {
		return 0, 0, 0, false
	}
	pin, touch = yubiKeyPolicies(reference, fields)
	return algorithm, pin, touch, true
}

func yubiKeyKeyAttributes(data []byte) (map[uint]byte, bool) {
	fields, err := iso7816.ParseAllTLV(data)
	if err != nil || len(data) != 3*len(fields) {
		return nil, false
	}
	values := make(map[uint]byte, len(fields))
	for _, field := range fields {
		if len(field.Value) != 1 {
			return nil, false
		}
		if _, duplicate := values[field.Tag]; duplicate {
			return nil, false
		}
		switch field.Tag {
		case 0x80:
		case piv.TagPinPolicy, piv.TagTouchPolicy:
			if field.Value[0] > 3 {
				return nil, false
			}
		default:
			return nil, false
		}
		values[field.Tag] = field.Value[0]
	}
	return values, true
}

func yubiKeyPolicies(reference piv.Slot, values map[uint]byte) (pin, touch byte) {
	pin, touch = values[piv.TagPinPolicy], values[piv.TagTouchPolicy]
	if pin == piv.PinPolicyDefault {
		pin = profile.YubiKeyDefaultPINPolicy(reference)
	}
	if touch == piv.TouchPolicyDefault {
		touch = piv.TouchPolicyNever
	}
	return pin, touch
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

func yubiKeyPublicTemplate(algorithm byte, public crypto.PublicKey) ([]byte, error) {
	object, err := piv.EncodePublicKeyObject(algorithm, public)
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
