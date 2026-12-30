package yubikey

import (
	"bytes"
	"errors"
	"slices"
	"time"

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
	reply, err := authenticateSlot(p, x)
	chunks := p.rsa2048FirstResponseChunks
	if len(chunks) != 0 && reply.SW == driver.SWOK && cmd.P1 == piv.AlgRSA2048 && cmd.Channel == 0 && isSigningCommand(p, cmd) {
		// Round-robin through the first-fragment sizes from the hardware traces.
		index, _ := x.ConnectionState.(int)
		reply.FirstResponseLimit = chunks[index]
		x.ConnectionState = (index + 1) % len(chunks)
	}
	return reply, err
}

func authenticateSlot(p model, x *driver.Exchange) (driver.Reply, error) {
	state, cmd := x.State, x.Command
	pinVerified, pinFresh := x.Session.PIN, x.PINFresh
	resp := driver.Reply{SW: iso7816.SwIncorrectP1P2, Selector: piv.Slot(cmd.P2).String()}
	slot, ok := state.Slots[cmd.P2]
	if !ok || !p.retainsPrivateKey(cmd.P1) {
		return resp, nil
	}
	inner, templateOK := profile.FixedTLV(cmd.Data, 0x7c)
	hasPlaceholder := len(inner) >= 2 && inner[0] == 0x82 && inner[1] == 0
	if hasPlaceholder {
		inner = inner[2:]
	}
	yubiKey5ECDH := p.Firmware != nil && p.Firmware[0] == 5 &&
		(cmd.P1 == piv.AlgECCP256 || cmd.P1 == piv.AlgECCP384)
	if yubiKey5ECDH && !hasPlaceholder && bytes.HasSuffix(inner, []byte{0x82, 0}) {
		peer := inner[:len(inner)-2]
		if _, ok := profile.FixedTLV(peer, 0x85); ok {
			inner = peer
		}
	}
	_, peerTemplate := profile.FixedTLV(inner, 0x85)
	agreement := yubiKey5ECDH && templateOK && peerTemplate
	if slot.PrivateKey != "present" {
		resp.SW = iso7816.SwReferencedDataNotFound
		switch p.ID {
		case neoID:
			resp.SW = 0x6b00
		case yubiKey4ID, yubiKey543ID:
			resp.SW = driver.SWWrongData
		default:
			if agreement {
				resp.SW = driver.SWWrongData
			}
		}
		return resp, nil
	}
	if slot.Algorithm != cmd.P1 {
		if agreement {
			resp.SW = driver.SWWrongData
		}
		return resp, nil
	}
	if legacyX25519MetadataOnly(p, slot) {
		return resp, nil
	}

	// The dynamic authentication template contains a signing challenge or
	// an ECDH peer public key, with a response placeholder where required.
	resp.SW = driver.SWWrongData
	if !templateOK {
		return resp, nil
	}
	qualifiedP256 := p.qualifiedCrypto && cmd.P1 == piv.AlgECCP256
	if !hasPlaceholder && !qualifiedP256 && !agreement {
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
	if cmd.P1 == piv.AlgX25519 || (p.qualifiedCrypto || p.ecdhAgreement) && maxDigest != 0 && (hasPlaceholder || agreement) && len(inner) != 0 && inner[0] == 0x85 {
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
	if !authorizeSlotTouch(p, x, slot) {
		if slot.PINPolicy == piv.PinPolicyAlways {
			// A touch timeout leaves the pending verification available on retry.
			x.Session.PINFresh = pinFresh
		}
		resp.SW = driver.SWSecurityStatus
		return resp, nil
	}
	if !pinAllowed {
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
	if p.ID == neoID && inputTag == 0x81 && slot.PINPolicy != piv.PinPolicyAlways {
		x.Session.PINFresh = pinFresh
	}
	resp.SW = driver.SWOK
	resp.Data = iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, output))
	return resp, nil
}

func authorizeSlotTouch(p model, x *driver.Exchange, slot profile.Slot) bool {
	if p.ID == neoID || slot.TouchPolicy == piv.TouchPolicyNever {
		return true
	}
	if p.ID == yubiKey4ID && slot.TouchPolicy == piv.TouchPolicyCached || x.Touch == nil {
		return false
	}
	request := driver.TouchRequest{Reference: x.Command.P2, Policy: slot.TouchPolicy}
	if slot.TouchPolicy == piv.TouchPolicyCached {
		request.CacheFor = 15 * time.Second
	}
	return x.Touch(request)
}
