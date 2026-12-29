package yubikey

import (
	"errors"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func isSigningCommand(p model, cmd apdu.Command) bool {
	return cmd.INS == 0x87 && !cmd.Proprietary && cmd.P2 != byte(piv.SlotManagement) &&
		slices.Contains(p.signingAlgorithms, cmd.P1)
}

func runPrivateOperation(p model, x *driver.Exchange) (driver.Reply, error) {
	cmd := x.Command
	reply, err := authenticateSlot(p, x.State, cmd, x.Session.PIN, x.PINFresh)
	chunks := p.rsa2048FirstResponseChunks
	if len(chunks) != 0 && reply.SW == driver.SWOK && cmd.P1 == piv.AlgRSA2048 && cmd.Channel == 0 && isSigningCommand(p, cmd) {
		// Round-robin through the first-fragment sizes from the hardware traces.
		index, _ := x.ConnectionState.(int)
		reply.FirstResponseLimit = chunks[index]
		x.ConnectionState = (index + 1) % len(chunks)
	}
	return reply, err
}

func authenticateSlot(p model, state *profile.State, cmd apdu.Command, pinVerified, pinFresh bool) (driver.Reply, error) {
	resp := driver.Reply{SW: iso7816.SwIncorrectP1P2, Selector: piv.Slot(cmd.P2).String()}
	slot, ok := state.Slots[cmd.P2]
	if !ok || !p.retainsPrivateKey(cmd.P1) {
		return resp, nil
	}
	if slot.PrivateKey != "present" {
		resp.SW = iso7816.SwReferencedDataNotFound
		return resp, nil
	}
	if slot.Algorithm != cmd.P1 {
		return resp, nil
	}
	if legacyX25519MetadataOnly(p, slot) {
		return resp, nil
	}

	// The dynamic authentication template contains a response placeholder
	// and either a signing challenge or an ECDH peer public key.
	resp.SW = driver.SWWrongData
	inner, ok := profile.FixedTLV(cmd.Data, 0x7c)
	if !ok {
		return resp, nil
	}
	qualifiedP256 := p.qualifiedCrypto && cmd.P1 == piv.AlgECCP256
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
	if cmd.P1 == piv.AlgX25519 || (p.qualifiedCrypto || p.ecdhAgreement) && maxDigest != 0 && hasPlaceholder && len(inner) != 0 && inner[0] == 0x85 {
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
		resp.SW = driver.SWSecurityStatus
		return resp, nil
	}
	key, err := restorePrivateKey(slot)
	if err != nil {
		return driver.Reply{}, err
	}
	var output []byte
	switch {
	case inputTag == 0x85:
		output, err = key.AgreeECDH(input)
	case driver.IsRSAAlgorithm(cmd.P1):
		output, err = key.ApplyRSARepresentative(input)
	default:
		output, err = key.Sign(input, nil)
	}
	if errors.Is(err, cardcrypto.ErrInvalidECDHPeer) || errors.Is(err, cardcrypto.ErrInvalidRSARepresentative) {
		return resp, nil
	}
	if err != nil {
		return driver.Reply{}, err
	}
	resp.SW = driver.SWOK
	resp.Data = iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, output))
	return resp, nil
}
