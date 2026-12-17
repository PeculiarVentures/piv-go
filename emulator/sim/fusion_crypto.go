package sim

import (
	"bytes"
	"errors"
	"maps"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func fusionPrimarySlot(tag uint) byte {
	slot := byte(tag) + 0x90
	if tag != 0 && profile.FusionGenerationTag(slot) == tag {
		return slot
	}
	return 0
}

var fusionP256Parameters = internalutil.SafeNetP256Parameters()

func fusionLoadP256Parameter(session *cardSession, tag uint, value []byte) bool {
	slot := fusionPrimarySlot(tag)
	outer, rest, err := iso7816.ParseTLV(value)
	if slot == 0 || err != nil || len(rest) != 0 || outer.Tag != 0x7f49 {
		return false
	}
	fields, err := iso7816.ParseAllTLV(outer.Value)
	if err != nil || len(fields) != 2 || fields[0].Tag != 0x80 || !bytes.Equal(fields[0].Value, []byte{piv.AlgECCP256}) {
		return false
	}
	for i, param := range fusionP256Parameters {
		if fields[1].Tag == param.Tag && bytes.Equal(fields[1].Value, param.Value) {
			session.fusionP256Parameters[slot-0x9a] |= 1 << i
			return true
		}
	}
	return false
}

func fusionGenerateKey(state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	resp := modelResponse{SW: iso7816.SwIncorrectP1P2, Selector: piv.Slot(cmd.P2).String()}
	tag := profile.FusionGenerationTag(cmd.P2)
	if cmd.P1 != 0 || tag == 0 {
		return resp, nil
	}
	if !session.mgm {
		resp.SW = swSecurityStatus
		return resp, nil
	}
	resp.SW = swWrongData
	template, ok := profile.FixedTLV(cmd.Data, 0xac)
	if !ok {
		return resp, nil
	}
	algorithmField, ok := profile.FixedTLV(template, 0x80)
	if !ok || len(algorithmField) != 1 {
		return resp, nil
	}
	algorithm := algorithmField[0]
	keyType := profile.FusionCryptoAlgorithm(algorithm)
	if keyType == "" {
		return resp, nil
	}
	if algorithm == piv.AlgECCP256 && session.fusionP256Parameters[cmd.P2-0x9a] != (1<<len(fusionP256Parameters))-1 {
		resp.SW = swConditions
		return resp, nil
	}
	key, err := cardcrypto.Generate(keyType)
	if err != nil {
		return modelResponse{}, err
	}
	public, err := keyPublicTemplate(algorithm, key.Public())
	if err != nil {
		return modelResponse{}, err
	}
	der, err := key.MarshalPKCS8()
	if err != nil {
		return modelResponse{}, err
	}
	state.FusionGeneration = maps.Clone(state.FusionGeneration)
	if state.FusionGeneration == nil {
		state.FusionGeneration = make(map[uint]profile.FusionGenerationObject)
	}
	state.FusionGeneration[tag] = profile.FusionGenerationObject{
		FusionGenerationState: profile.FusionGenerationState{PrivatePresent: true, PublicPresent: true},
		Algorithm:             algorithm,
		PrivateKeyPKCS8:       der,
	}
	session.fusionP256Parameters[cmd.P2-0x9a] = 0
	resp.Data, resp.SW = public, swOK
	return resp, nil
}

func fusionSigningCommand(p profile.Profile, cmd apdu.Command) bool {
	return p.FusionCrypto && cmd.INS == 0x87 && !cmd.Proprietary &&
		profile.FusionGenerationTag(cmd.P2) != 0 && profile.FusionCryptoAlgorithm(cmd.P1) != ""
}

func fusionSign(state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	resp := modelResponse{SW: iso7816.SwIncorrectP1P2, Selector: piv.Slot(cmd.P2).String()}
	object := state.FusionGeneration[profile.FusionGenerationTag(cmd.P2)]
	if object.Algorithm != cmd.P1 || len(object.PrivateKeyPKCS8) == 0 {
		return resp, nil
	}
	if !session.pin {
		resp.SW = swSecurityStatus
		return resp, nil
	}
	resp.SW = swWrongData
	inner, ok := profile.FixedTLV(cmd.Data, 0x7c)
	if !ok || !bytes.HasPrefix(inner, []byte{0x82, 0}) {
		return resp, nil
	}
	input, ok := profile.FixedTLV(inner[2:], 0x81)
	if !ok {
		return resp, nil
	}
	key, err := cardcrypto.ParsePKCS8(profile.FusionCryptoAlgorithm(cmd.P1), object.PrivateKeyPKCS8)
	if err != nil {
		return modelResponse{}, ErrUnmodeled
	}
	var signature []byte
	if isRSAAlgorithm(cmd.P1) {
		signature, err = key.ApplyRSARepresentative(input)
	} else {
		width := 32
		if cmd.P1 == piv.AlgECCP384 {
			width = 48
		}
		if len(input) == 0 || len(input) > width {
			return resp, nil
		}
		signature, err = key.Sign(input, nil)
	}
	if errors.Is(err, cardcrypto.ErrInvalidRSARepresentative) {
		return resp, nil
	}
	if err != nil {
		return modelResponse{}, err
	}
	resp.Data, resp.SW = iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, signature)), swOK
	return resp, nil
}
