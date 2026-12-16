package sim

import (
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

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

	// The P-256 form is one complete 7C with an empty response field and
	// a digest of up to 32 bytes. SignECDSA supplies all 32 bytes.
	resp.SW = swWrongData
	inner, ok := profile.FixedTLV(cmd.Data, 0x7c)
	if !ok || len(inner) < 2 || inner[0] != 0x82 || inner[1] != 0x00 {
		return resp, nil
	}
	digest, ok := profile.FixedTLV(inner[2:], 0x81)
	if !ok || len(digest) == 0 || len(digest) > 32 {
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
	signature, err := key.Sign(digest, nil)
	if err != nil {
		return modelResponse{}, ErrUnmodeled
	}
	resp.SW = swOK
	resp.Data = iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, signature))
	return resp, nil
}
