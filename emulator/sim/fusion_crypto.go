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

// fusionECSetup records which primary slot has a complete set of curve
// parameters for a following GENERATE and which algorithm they belong to.
type fusionECSetup struct{ slot, algorithm byte }

// The generation flow may clear the slot's public aliases after sending
// the same six domain parameters that begin an EC import.
func fusionGenerationFollowup(p profile.Profile, slot byte, cmd apdu.Command) bool {
	if cmd.CLA != 0 {
		return false
	}
	if cmd.INS == 0x47 && cmd.P1 == 0 && cmd.P2 == slot {
		return true
	}
	if cmd.INS != 0xdb || cmd.P1 != 0x3f || cmd.P2 != 0xff {
		return false
	}
	selector, value, ok := parseSelector(cmd.Data, 0x5c)
	if !ok || !bytes.Equal(value, []byte{0x53, 0}) {
		return false
	}
	object, _ := piv.ObjectIDForSlot(piv.Slot(slot)) // A primary slot has a public object.
	standard, found := p.Binding(appletAddress(p, profile.PIV, profile.PIVData, iso7816.EncodeTag(object)))
	alias, bound := p.Binding(appletAddress(p, profile.PIV, profile.PIVData, selector))
	return found && bound && standard.Cell == alias.Cell && alias.WriteMGM && alias.ClearEmpty
}

func fusionGenerateKey(p profile.Profile, state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	resp := modelResponse{SW: iso7816.SwIncorrectP1P2, Selector: piv.Slot(cmd.P2).String()}
	ready := session.fusionECReady
	session.fusionECReady = fusionECSetup{}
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
	// A well-formed RSA-1024 GENERATE returned 6A80 in 9A. The other
	// primary slots inherit the refusal. Existing RSA-1024 keys remain usable.
	if algorithm == piv.AlgRSA1024 {
		return resp, nil
	}
	keyType := profile.FusionCryptoAlgorithm(algorithm)
	if keyType == "" {
		return resp, nil
	}
	if ready != (fusionECSetup{cmd.P2, algorithm}) {
		switch algorithm {
		case piv.AlgECCP256:
			resp.SW = swConditions
			return resp, nil
		case piv.AlgECCP384:
			if cmd.P2 == byte(piv.SlotAuthentication) && fusionAuthSlotEmpty(p, state, tag) {
				setFusionGenerationObject(state, tag, profile.FusionGenerationObject{
					Algorithm: algorithm, Incomplete: true,
				})
			}
			return resp, nil
		}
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
	setFusionGenerationObject(state, tag, profile.FusionGenerationObject{
		FusionGenerationState: profile.FusionGenerationState{PrivatePresent: true, PublicPresent: true},
		Algorithm:             algorithm,
		PrivateKeyPKCS8:       der,
	})
	resp.Data, resp.SW = public, swOK
	return resp, nil
}

// The failed generation was observed on 9A with an empty container and both
// public views absent. Preserve an existing key or public object on rejection.
func fusionAuthSlotEmpty(p profile.Profile, state *profile.State, generationTag uint) bool {
	if _, exists := state.FusionGeneration[generationTag]; exists {
		return false
	}
	for _, selector := range []uint{piv.ObjectCertPIVAuth, 0xfff305} {
		binding, ok := p.Binding(appletAddress(p, profile.PIV, profile.PIVData, iso7816.EncodeTag(selector)))
		if !ok || state.Cells[binding.Cell].Present {
			return false
		}
	}
	return true
}

func setFusionGenerationObject(state *profile.State, tag uint, object profile.FusionGenerationObject) {
	objects := maps.Clone(state.FusionGeneration)
	if objects == nil {
		objects = make(map[uint]profile.FusionGenerationObject)
	}
	objects[tag] = object
	state.FusionGeneration = objects
}

func fusionSigningCommand(p profile.Profile, cmd apdu.Command) bool {
	if !p.FusionCrypto || cmd.INS != 0x87 || cmd.Proprietary {
		return false
	}
	return profile.FusionGenerationTag(cmd.P2) != 0 && profile.FusionCryptoAlgorithm(cmd.P1) != "" ||
		p.FusionSupportsImport(profile.FusionKeyTag(cmd.P2)) && profile.FusionImportAlgorithm(cmd.P1) != ""
}

func fusionSign(state *profile.State, session *cardSession, cmd apdu.Command) (modelResponse, error) {
	resp := modelResponse{SW: iso7816.SwIncorrectP1P2, Selector: piv.Slot(cmd.P2).String()}
	object := state.FusionGeneration[profile.FusionKeyTag(cmd.P2)]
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
	key, err := object.RestorePrivateKey()
	if err != nil {
		return modelResponse{}, err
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
