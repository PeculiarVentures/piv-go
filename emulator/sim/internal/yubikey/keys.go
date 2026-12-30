package yubikey

import (
	"fmt"
	"maps"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func slotMetadata(slot profile.Slot, reference piv.Slot) (driver.Reply, error) {
	resp := driver.Reply{SW: iso7816.SwReferencedDataNotFound, Selector: reference.String()}
	if slot.PrivateKey != "present" {
		return resp, nil
	}
	template, rest, err := iso7816.ParseTLV(slot.PublicKey)
	if err != nil || len(rest) != 0 || template.Tag != 0x7f49 {
		return driver.Reply{}, fmt.Errorf("invalid stored YubiKey public key template")
	}
	origin := byte(1) // Generated on the card.
	if slot.Imported {
		origin = 2
	}
	resp.Data = []byte{0x01, 1, slot.Algorithm, 0x02, 2, slot.PINPolicy, slot.TouchPolicy, 0x03, 1, origin}
	resp.Data = append(resp.Data, iso7816.EncodeTLV(0x04, template.Value)...)
	resp.SW = driver.SWOK
	return resp, nil
}

func generateKey(p model, state *profile.State, session *driver.Session, cmd apdu.Command) (driver.Reply, error) {
	reference := piv.Slot(cmd.P2)
	resp := driver.Reply{SW: iso7816.SwIncorrectP1P2, Selector: reference.String()}
	if _, ok := state.Slots[cmd.P2]; cmd.P1 != 0 || !ok {
		if p.ID == neoID && cmd.P1 == 0 && piv.IsRetiredSlot(reference) {
			resp.SW = 0x6b00
			if !session.MGM {
				resp.SW = driver.SWSecurityStatus
			}
		}
		return resp, nil
	}
	if !session.MGM {
		resp.SW = driver.SWSecurityStatus
		return resp, nil
	}
	algorithm, pinPolicy, touchPolicy, ok := generationParameters(reference, cmd.Data)
	if !ok || !slices.Contains(p.algorithms, algorithm) || p.ID == yubiKey4ID && touchPolicy == piv.TouchPolicyCached {
		resp.SW = driver.SWWrongData
		return resp, nil
	}
	if p.ID == neoID {
		touchPolicy = piv.TouchPolicyNever
	}
	key, err := cardcrypto.Generate(cryptoAlgorithm(algorithm))
	if err != nil {
		return driver.Reply{}, err
	}
	slot := profile.Slot{Algorithm: algorithm, PINPolicy: pinPolicy, TouchPolicy: touchPolicy}
	template, err := installKey(p, state, reference, slot, key)
	if err != nil {
		return driver.Reply{}, err
	}
	resp.Data = template
	resp.SW = driver.SWOK
	return resp, nil
}

func importKey(p model, state *profile.State, session *driver.Session, cmd apdu.Command) (driver.Reply, error) {
	reference := piv.Slot(cmd.P2)
	resp := driver.Reply{SW: iso7816.SwIncorrectP1P2, Selector: reference.String()}
	if _, ok := state.Slots[cmd.P2]; !p.importsAlgorithm(cmd.P1) || !ok {
		if p.ID == neoID && (ok && cmd.P1 == piv.AlgECCP384 || piv.IsRetiredSlot(reference)) {
			resp.SW = driver.SWWrongData
			if !session.MGM {
				resp.SW = driver.SWSecurityStatus
			}
		}
		return resp, nil
	}
	if !session.MGM {
		resp.SW = driver.SWSecurityStatus
		return resp, nil
	}
	if cmd.HasLe {
		resp.SW = driver.SWWrongLength
		return resp, nil
	}
	resp.SW = driver.SWWrongData
	key, fields, ok := importData(cmd.P1, cmd.Data)
	if !ok {
		return resp, nil
	}
	pin, touch := keyPolicies(reference, fields)
	if p.ID == yubiKey4ID && touch == piv.TouchPolicyCached {
		return resp, nil
	}
	slot := profile.Slot{Algorithm: cmd.P1, PINPolicy: pin, TouchPolicy: touch, Imported: true}
	if _, err := installKey(p, state, reference, slot, key); err != nil {
		return driver.Reply{}, err
	}
	resp.SW = driver.SWOK
	return resp, nil
}

func importData(algorithm byte, data []byte) (cardcrypto.Key, map[uint]byte, bool) {
	var tag byte
	count, tlvSize := 1, 34 // One-byte tag, one-byte length and 32 bytes of key material.
	switch algorithm {
	case piv.AlgECCP256:
		tag = 0x06
	case piv.AlgECCP384:
		tag, tlvSize = 0x06, 2+48
	case piv.AlgEd25519:
		tag = 0x07
	case piv.AlgX25519:
		tag = 0x08
	case piv.AlgRSA1024:
		tag, count, tlvSize = 0x01, 5, 2+64
	case piv.AlgRSA2048:
		tag, count, tlvSize = 0x01, 5, 3+128
	case piv.AlgRSA3072:
		tag, count, tlvSize = 0x01, 5, 3+192
	case piv.AlgRSA4096:
		tag, count, tlvSize = 0x01, 5, 4+256
	default:
		return cardcrypto.Key{}, nil, false
	}
	if len(data) < count*tlvSize || len(data) > count*tlvSize+6 {
		return cardcrypto.Key{}, nil, false
	}
	var parts [5][]byte
	for i := range count {
		part, ok := profile.FixedTLV(data[:tlvSize], tag+byte(i))
		if !ok {
			return cardcrypto.Key{}, nil, false
		}
		parts[i], data = part, data[tlvSize:]
	}
	fields, ok := keyAttributes(data)
	if _, algorithmTag := fields[0x80]; !ok || algorithmTag {
		return cardcrypto.Key{}, nil, false
	}
	var key cardcrypto.Key
	var err error
	switch algorithm {
	case piv.AlgECCP256, piv.AlgECCP384:
		key, err = cardcrypto.ImportECDSA(cryptoAlgorithm(algorithm), parts[0])
	case piv.AlgEd25519:
		key, err = cardcrypto.ImportEd25519(parts[0])
	case piv.AlgX25519:
		key, err = cardcrypto.ImportX25519(parts[0])
	default:
		key, err = cardcrypto.ImportRSACRT(cryptoAlgorithm(algorithm), parts)
	}
	return key, fields, err == nil
}

func installKey(p model, state *profile.State, reference piv.Slot, slot profile.Slot, key cardcrypto.Key) ([]byte, error) {
	template, err := driver.KeyPublicTemplate(slot.Algorithm, key.Public())
	if err != nil {
		return nil, err
	}
	slot.PrivateKey = "present"
	slot.PublicKey = template
	if p.retainsPrivateKey(slot.Algorithm) {
		slot.PrivateKeyPKCS8, err = key.MarshalPKCS8()
		if err != nil {
			return nil, err
		}
	}
	state.Slots = maps.Clone(state.Slots)
	state.Slots[byte(reference)] = slot
	return template, nil
}

func restorePrivateKey(slot profile.Slot) (cardcrypto.Key, error) {
	algorithm := cryptoAlgorithm(slot.Algorithm)
	if slot.Imported {
		return cardcrypto.ParseImportedPKCS8(algorithm, slot.PrivateKeyPKCS8)
	}
	return cardcrypto.ParsePKCS8(algorithm, slot.PrivateKeyPKCS8)
}

func cryptoAlgorithm(algorithm byte) cardcrypto.Algorithm {
	switch algorithm {
	case piv.AlgRSA1024:
		return cardcrypto.RSA1024
	case piv.AlgRSA2048:
		return cardcrypto.RSA2048
	case piv.AlgRSA3072:
		return cardcrypto.RSA3072
	case piv.AlgRSA4096:
		return cardcrypto.RSA4096
	case piv.AlgECCP256:
		return cardcrypto.ECDSAP256
	case piv.AlgECCP384:
		return cardcrypto.ECDSAP384
	case piv.AlgEd25519:
		return cardcrypto.Ed25519
	case piv.AlgX25519:
		return cardcrypto.X25519
	default:
		return ""
	}
}

func generationParameters(reference piv.Slot, data []byte) (algorithm, pin, touch byte, ok bool) {
	inner, ok := profile.FixedTLV(data, 0xac)
	if !ok || len(inner) > 9 {
		return 0, 0, 0, false
	}
	fields, ok := keyAttributes(inner)
	if !ok {
		return 0, 0, 0, false
	}
	algorithm, ok = fields[0x80]
	if !ok {
		return 0, 0, 0, false
	}
	pin, touch = keyPolicies(reference, fields)
	return algorithm, pin, touch, true
}

func keyAttributes(data []byte) (map[uint]byte, bool) {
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

func keyPolicies(reference piv.Slot, values map[uint]byte) (pin, touch byte) {
	pin, touch = values[piv.TagPinPolicy], values[piv.TagTouchPolicy]
	if pin == piv.PinPolicyDefault {
		pin = defaultPINPolicy(reference)
	}
	if touch == piv.TouchPolicyDefault {
		touch = piv.TouchPolicyNever
	}
	return pin, touch
}

func defaultPINPolicy(reference piv.Slot) byte {
	switch reference {
	case piv.SlotSignature:
		return piv.PinPolicyAlways
	case piv.SlotCardAuth:
		return piv.PinPolicyNever
	default:
		return piv.PinPolicyOnce
	}
}

func deleteKey(state *profile.State, session *driver.Session, cmd apdu.Command) driver.Reply {
	resp := driver.Reply{Selector: piv.Slot(cmd.P2).String()}
	slot, ok := state.Slots[cmd.P2]
	switch {
	case !ok:
		resp.SW = iso7816.SwIncorrectP1P2
	case !session.MGM:
		resp.SW = driver.SWSecurityStatus
	case len(cmd.Data) != 0 || cmd.HasLe:
		resp.SW = driver.SWWrongLength
	case slot.PrivateKey != "present":
		resp.SW = iso7816.SwReferencedDataNotFound
	default:
		state.Slots = maps.Clone(state.Slots)
		state.Slots[cmd.P2] = profile.Slot{PrivateKey: profile.Absent}
		resp.SW = driver.SWOK
	}
	return resp
}
