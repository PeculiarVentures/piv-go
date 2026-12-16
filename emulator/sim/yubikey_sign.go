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

func yubiKeySign(p profile.Profile, state *profile.State, cmd apdu.Command, pinVerified, pinFresh bool) (modelResponse, error) {
	resp := modelResponse{SW: iso7816.SwIncorrectP1P2, Selector: piv.Slot(cmd.P2).String()}
	slot, ok := state.Slots[cmd.P2]
	if !ok || !slices.Contains(p.SigningAlgorithms, cmd.P1) {
		return resp, nil
	}
	if slot.PrivateKey != "present" {
		resp.SW = iso7816.SwReferencedDataNotFound
		return resp, nil
	}
	if slot.Algorithm != cmd.P1 {
		return resp, nil
	}

	// Signing uses one complete 7C with an empty response field followed
	// by the RSA representative, ECDSA digest, or Ed25519 message.
	resp.SW = swWrongData
	inner, ok := profile.FixedTLV(cmd.Data, 0x7c)
	if !ok || len(inner) < 2 || inner[0] != 0x82 || inner[1] != 0x00 {
		return resp, nil
	}
	input, ok := profile.FixedTLV(inner[2:], 0x81)
	if !ok {
		return resp, nil
	}
	var maxDigest int
	switch cmd.P1 {
	case piv.AlgECCP256:
		maxDigest = 32
	case piv.AlgECCP384:
		maxDigest = 48
	}
	if maxDigest != 0 && (len(input) == 0 || len(input) > maxDigest) {
		return resp, nil
	}

	pinAllowed := slot.PINPolicy == piv.PinPolicyNever ||
		slot.PINPolicy == piv.PinPolicyOnce && pinVerified ||
		slot.PINPolicy == piv.PinPolicyAlways && pinFresh
	if !pinAllowed || slot.TouchPolicy != piv.TouchPolicyNever {
		resp.SW = swSecurityStatus
		return resp, nil
	}
	key, err := cardcrypto.ParsePKCS8(profile.YubiKeyCryptoAlgorithm(slot.Algorithm), slot.PrivateKeyPKCS8)
	if err != nil {
		return modelResponse{}, ErrUnmodeled
	}
	var signature []byte
	if isYubiKeyRSA(cmd.P1) {
		signature, err = key.ApplyRSARepresentative(input)
		if errors.Is(err, cardcrypto.ErrInvalidRSARepresentative) {
			return resp, nil
		}
	} else {
		signature, err = key.Sign(input, nil)
	}
	if err != nil {
		return modelResponse{}, ErrUnmodeled
	}
	resp.SW = swOK
	resp.Data = iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, signature))
	return resp, nil
}

func isYubiKeyRSA(algorithm byte) bool {
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072, piv.AlgRSA4096:
		return true
	default:
		return false
	}
}
