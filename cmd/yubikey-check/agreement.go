package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func cryptoAgreementPeer(algorithm byte, public crypto.PublicKey) (peer, want []byte, err error) {
	var curve ecdh.Curve
	switch algorithm {
	case piv.AlgECCP256:
		curve = ecdh.P256()
	case piv.AlgECCP384:
		curve = ecdh.P384()
	case piv.AlgX25519:
		curve = ecdh.X25519()
	default:
		return nil, nil, errors.New("unsupported agreement algorithm")
	}
	var card *ecdh.PublicKey
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		card, err = key.ECDH()
	case *ecdh.PublicKey:
		card = key
	case *piv.OpaquePublicKey:
		card, err = curve.NewPublicKey(key.Raw)
	default:
		return nil, nil, errors.New("invalid agreement public-key type")
	}
	if err != nil || card == nil || card.Curve() != curve {
		return nil, nil, errors.New("agreement public key does not match the selected curve")
	}
	private, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, errors.New("could not create the host agreement peer")
	}
	want, err = private.ECDH(card)
	if err != nil {
		return nil, nil, errors.New("could not calculate the host agreement result")
	}
	return private.PublicKey().Bytes(), want, nil
}

func cryptoAgreementCommand(slot piv.Slot, algorithm byte, peer []byte, form string) (*iso7816.Command, error) {
	input := iso7816.EncodeTLV(0x85, peer)
	switch form {
	case "canonical":
		input = append(iso7816.EncodeTLV(0x82, nil), input...)
	case "without-82":
	case "82-after-85":
		input = append(input, iso7816.EncodeTLV(0x82, nil)...)
	default:
		return nil, errors.New("unrecognized agreement template")
	}
	return &iso7816.Command{Ins: 0x87, P1: algorithm, P2: byte(slot), Le: 256, Data: iso7816.EncodeTLV(0x7c, input)}, nil
}

// agreementProbe retains only framing, status, length and host verification.
// Both peer and expected secret remain in memory, outside the report.
func (r *runner) agreementProbe(step string, slot piv.Slot, algorithm byte, peer, want []byte, form string) ([]byte, uint16, error) {
	command, err := cryptoAgreementCommand(slot, algorithm, peer, form)
	if err != nil {
		return nil, 0, err
	}
	r.phase = step
	response, err := r.client.Execute(command)
	if err != nil {
		return nil, 0, errors.New("agreement exchange failed")
	}
	defer clear(response.Data)
	var result []byte
	if response.IsSuccess() {
		result, err = cryptoAgreementOutput(response.Data)
		if err != nil {
			return nil, response.StatusWord(), err
		}
	}
	verified := response.IsSuccess() && want != nil && cryptoEqual(result, want)
	if err := r.observe(step, map[string]any{"operation": "ecdh", "template": form, "status": fmt.Sprintf("%04X", response.StatusWord()), "peer_length": len(peer), "result_length": len(result), "verified": verified}); err != nil {
		clear(result)
		return nil, response.StatusWord(), err
	}
	if verified && r.current != nil {
		r.current.Agreement = "PASS"
	}
	if response.IsSuccess() && !verified {
		clear(result)
		return nil, response.StatusWord(), errors.New("unexpected agreement success or incorrect shared secret")
	}
	return result, response.StatusWord(), nil
}

func cryptoAgreementOutput(data []byte) ([]byte, error) {
	outer, rest, err := iso7816.ParseTLV(data)
	if err != nil || outer.Tag != 0x7c || len(rest) != 0 {
		return nil, errors.New("malformed agreement response")
	}
	values, err := iso7816.ParseAllTLV(outer.Value)
	if err != nil || len(values) != 1 || values[0].Tag != 0x82 {
		return nil, errors.New("missing agreement result")
	}
	return append([]byte(nil), values[0].Value...), nil
}

func (r *runner) agreementCases(slot piv.Slot, algorithm byte, public crypto.PublicKey) error {
	peer, want, err := cryptoAgreementPeer(algorithm, public)
	if err != nil {
		return err
	}
	defer clear(want)
	if err := r.reconnect(true); err != nil {
		return err
	}
	result, _, err := r.agreementProbe("agreement-before-pin", slot, algorithm, peer, want, "canonical")
	clear(result)
	if err != nil {
		return err
	}
	if err := r.verify(); err != nil {
		return err
	}
	forms := []string{"canonical"}
	if algorithm != piv.AlgX25519 {
		forms = append(forms, "without-82", "82-after-85")
	}
	for _, form := range forms {
		result, sw, err := r.agreementProbe("agreement-verified-"+form, slot, algorithm, peer, want, form)
		clear(result)
		if err != nil {
			return err
		}
		if sw != iso7816.SwSuccess {
			return fmt.Errorf("verified agreement rejected with %04X: %w", sw, errRejected)
		}
	}
	result, sw, err := r.agreementProbe("agreement-pin-once-repeat", slot, algorithm, peer, want, "canonical")
	clear(result)
	if err != nil {
		return err
	}
	if sw != iso7816.SwSuccess {
		return fmt.Errorf("repeated agreement rejected with %04X: %w", sw, errRejected)
	}
	invalid := make([]byte, len(peer))
	if algorithm != piv.AlgX25519 {
		invalid[0] = 4
	}
	result, _, err = r.agreementProbe("agreement-invalid-peer", slot, algorithm, invalid, nil, "canonical")
	clear(result)
	if err != nil {
		return err
	}
	// Confirm that rejection did not replace or corrupt the original slot key.
	if err := r.verify(); err != nil {
		return err
	}
	result, sw, err = r.agreementProbe("agreement-after-invalid-peer", slot, algorithm, peer, want, "canonical")
	clear(result)
	if err != nil {
		return err
	}
	if sw != iso7816.SwSuccess {
		return errors.New("the agreement key is unusable after invalid peer input")
	}
	mismatch := byte(piv.AlgECCP256)
	if algorithm == piv.AlgECCP256 {
		mismatch = piv.AlgECCP384
	}
	result, _, err = r.agreementProbe("agreement-algorithm-mismatch", slot, mismatch, peer, nil, "canonical")
	clear(result)
	if err != nil {
		return err
	}
	if err := r.verify(); err != nil {
		return err
	}
	result, sw, err = r.agreementProbe("agreement-after-algorithm-mismatch", slot, algorithm, peer, want, "canonical")
	clear(result)
	if err != nil {
		return err
	}
	if sw != iso7816.SwSuccess {
		return errors.New("the original key is unusable after algorithm mismatch")
	}
	if algorithm == piv.AlgX25519 {
		if err := r.reconnect(true); err != nil {
			return err
		}
		result, _, err = r.agreementProbe("x25519-short-before-pin", slot, algorithm, peer[:31], nil, "canonical")
		clear(result)
		if err != nil {
			return err
		}
		if err := r.verify(); err != nil {
			return err
		}
		result, _, err = r.agreementProbe("x25519-short-after-pin", slot, algorithm, peer[:31], nil, "canonical")
		clear(result)
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) agreementPINAlways(slot piv.Slot, algorithm byte, public crypto.PublicKey) error {
	peer, want, err := cryptoAgreementPeer(algorithm, public)
	if err != nil {
		return err
	}
	defer clear(want)
	for _, intervening := range []bool{false, true} {
		if err := r.reconnect(true); err != nil {
			return err
		}
		if err := r.verify(); err != nil {
			return err
		}
		step := "pin-always-immediate"
		if intervening {
			response, err := r.client.Execute(&iso7816.Command{Ins: 0xf7, P2: byte(slot), Le: -1})
			if err != nil {
				return errors.New("intervening metadata exchange failed")
			}
			if err := r.observe("pin-always-intervening-metadata", map[string]any{"status": fmt.Sprintf("%04X", response.StatusWord()), "length": len(response.Data)}); err != nil {
				return err
			}
			step = "pin-always-after-metadata"
		}
		result, sw, err := r.agreementProbe(step, slot, algorithm, peer, want, "canonical")
		clear(result)
		if err != nil {
			return err
		}
		if !intervening && sw != iso7816.SwSuccess {
			return fmt.Errorf("PIN Always immediate operation rejected: %w", errRejected)
		}
		result, _, err = r.agreementProbe(step+"-repeat", slot, algorithm, peer, want, "canonical")
		clear(result)
		if err != nil {
			return err
		}
	}
	return nil
}
