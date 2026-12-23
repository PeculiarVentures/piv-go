package sim

import (
	"errors"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func yubiKeySigningCommand(p profile.Profile, cmd apdu.Command) bool {
	return cmd.INS == 0x87 && !cmd.Proprietary && cmd.P2 != byte(piv.SlotManagement) &&
		slices.Contains(p.SigningAlgorithms, cmd.P1)
}

func yubiKeyAuthenticateSlot(p profile.Profile, state *profile.State, cmd apdu.Command, pinVerified, pinFresh bool) (modelResponse, error) {
	resp := modelResponse{SW: iso7816.SwIncorrectP1P2, Selector: piv.Slot(cmd.P2).String()}
	slot, ok := state.Slots[cmd.P2]
	if !ok || !p.RetainsPrivateKey(cmd.P1) {
		return resp, nil
	}
	if slot.PrivateKey != "present" {
		resp.SW = iso7816.SwReferencedDataNotFound
		return resp, nil
	}
	if slot.Algorithm != cmd.P1 {
		return resp, nil
	}

	// The dynamic authentication template contains a response placeholder
	// and either a signing challenge or an ECDH peer public key.
	resp.SW = swWrongData
	inner, ok := profile.FixedTLV(cmd.Data, 0x7c)
	if !ok {
		return resp, nil
	}
	qualifiedP256 := p.YubiKeyQualifiedCrypto && cmd.P1 == piv.AlgECCP256
	hasPlaceholder := len(inner) >= 2 && inner[0] == 0x82 && inner[1] == 0
	if hasPlaceholder {
		inner = inner[2:]
	} else if !qualifiedP256 {
		return resp, nil
	}
	var maxDigest int
	switch cmd.P1 {
	case piv.AlgECCP256:
		maxDigest = 32
		if qualifiedP256 && p.Firmware != nil && *p.Firmware == (profile.Version{3, 4, 9}) {
			maxDigest = 33
		}
	case piv.AlgECCP384:
		maxDigest = 48
	}
	inputTag := byte(0x81)
	if cmd.P1 == piv.AlgX25519 || p.YubiKeyQualifiedCrypto && maxDigest != 0 && hasPlaceholder && len(inner) != 0 && inner[0] == 0x85 {
		inputTag = 0x85
	}
	input, ok := profile.FixedTLV(inner, inputTag)
	if !ok || cmd.P1 == piv.AlgX25519 && len(input) != 32 {
		return resp, nil
	}
	if inputTag == 0x81 && maxDigest != 0 {
		if len(input) > maxDigest || len(input) == 0 && !qualifiedP256 {
			return resp, nil
		}
		// Hardware traces confirm successful status and signature-sized data.
		// Model the empty P-256 challenge as zero and use Go's ECDSA digest
		// truncation for the NEO's 33-byte challenge.
		if len(input) == 0 {
			input = []byte{0}
		}
	}

	pinAllowed := slot.PINPolicy == piv.PinPolicyNever ||
		slot.PINPolicy == piv.PinPolicyOnce && pinVerified ||
		slot.PINPolicy == piv.PinPolicyAlways && pinFresh
	if !pinAllowed || slot.TouchPolicy != piv.TouchPolicyNever {
		resp.SW = swSecurityStatus
		return resp, nil
	}
	key, err := slot.RestorePrivateKey()
	if err != nil {
		return modelResponse{}, ErrUnmodeled
	}
	var output []byte
	switch {
	case inputTag == 0x85:
		output, err = key.AgreeECDH(input)
	case isRSAAlgorithm(cmd.P1):
		output, err = key.ApplyRSARepresentative(input)
	default:
		output, err = key.Sign(input, nil)
	}
	if errors.Is(err, cardcrypto.ErrInvalidECDHPeer) || errors.Is(err, cardcrypto.ErrInvalidRSARepresentative) {
		return resp, nil
	}
	if err != nil {
		return modelResponse{}, ErrUnmodeled
	}
	resp.SW = swOK
	resp.Data = iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, output))
	return resp, nil
}

func isRSAAlgorithm(algorithm byte) bool {
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072, piv.AlgRSA4096:
		return true
	default:
		return false
	}
}
