package main

import (
	"bytes"
	"crypto"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// resetStage runs only after the core has confirmed a dedicated disposable card.
func (r *runner) resetStage() error {
	if err := r.runCase("set-pin-retries-authorization", 0, 0, func() error {
		for _, authorization := range []string{"neither", "pin-only", "management-only"} {
			if err := r.reconnect(true); err != nil {
				return err
			}
			if authorization == "pin-only" {
				if err := r.verify(); err != nil {
					return err
				}
			}
			if authorization == "management-only" {
				if err := r.authenticate(); err != nil {
					return err
				}
			}
			response, err := r.featureCommand("set-retries-"+authorization, iso7816.Command{Ins: 0xfa, P1: 4, P2: 5, Le: -1})
			if err != nil {
				return r.skipUnmodeled(err)
			}
			if response.IsSuccess() {
				return fmt.Errorf("retry setting accepted with missing authorization")
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := r.runCase("set-pin-retries-repeat-and-reconnect", 0, 0, func() error {
		if err := r.reconnect(true); err != nil {
			return err
		}
		if err := r.authenticate(); err != nil {
			return err
		}
		if err := r.verify(); err != nil {
			return err
		}
		response, err := r.featureCommand("set-retries-first", iso7816.Command{Ins: 0xfa, P1: 4, P2: 5, Le: -1})
		if err != nil {
			return r.skipUnmodeled(err)
		}
		if !response.IsSuccess() {
			return response.Err()
		}
		r.pin = "123456"
		if _, err = r.featureCommand("set-retries-immediate-repeat", iso7816.Command{Ins: 0xfa, P1: 7, P2: 8, Le: -1}); err != nil {
			return err
		}
		if err = r.reconnect(true); err != nil {
			return err
		}
		if err = r.observeCredentialMetadata("retries-after-reconnect"); err != nil {
			return err
		}
		if err = r.verify(); err != nil {
			return err
		}
		if err = r.client.ChangePUK("12345678", "12345678"); err != nil {
			return err
		}
		return r.observe("factory-credentials-after-retries", map[string]any{"pin_verified": true, "puk_verified": true})
	}); err != nil {
		return err
	}
	return r.runCase("piv-reset-ca-preservation", r.primary, piv.AlgECCP256, func() error {
		issuer, err := r.attestationIssuer()
		if err != nil {
			return err
		}
		if err := r.empty(r.primary); err != nil {
			return err
		}
		public, err := r.createKey(r.primary, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, false)
		if err != nil {
			return err
		}
		certificate, err := qualificationCertificate(public)
		if err != nil {
			return err
		}
		if err = r.authenticate(); err != nil {
			return err
		}
		if err = r.client.PutCertificate(r.primary, certificate); err != nil {
			return err
		}
		if err = r.verifyAttestation(r.primary, issuer, public); err != nil {
			return err
		}
		response, err := r.featureCommand("reset-before-blocking", iso7816.Command{Ins: 0xfb, Le: -1})
		if err != nil {
			return err
		}
		if response.IsSuccess() {
			return fmt.Errorf("PIV reset accepted before PIN and PUK blocking")
		}
		adapter := yubikey.NewAdapter()
		if err = adapter.ResetToken(adapters.NewSession(r.client), adapters.ResetTokenParams{}); err != nil {
			return err
		}
		// RESET completed. The key ownership record is discarded only after empty readback.
		if err = r.reconnect(true); err != nil {
			return err
		}
		for _, slot := range qualificationUserSlots() {
			if err = r.empty(slot); err != nil {
				return fmt.Errorf("post-reset slot %s is not empty: %w", slot, err)
			}
		}
		clear(r.owned)
		current, err := r.attestationIssuer()
		if err != nil {
			return err
		}
		if !bytes.Equal(current.Raw, issuer.Raw) {
			return fmt.Errorf("PIV reset changed the attestation CA")
		}
		r.pin = "123456"
		r.mgmAlg = piv.AlgAES192
		clear(r.mgm)
		r.mgm = qualificationFactoryManagementKey()
		if err = r.verify(); err != nil {
			return err
		}
		if err = r.authenticate(); err != nil {
			return err
		}
		if err = r.client.ChangePUK("12345678", "12345678"); err != nil {
			return err
		}
		if err = r.observeCredentialMetadata("factory-retries-after-reset"); err != nil {
			return err
		}
		if err = r.observe("reset-factory-state", map[string]any{"empty_slots": 24, "factory_pin_verified": true, "factory_puk_verified": true, "factory_management_key_verified": true, "attestation_ca_unchanged": true}); err != nil {
			return err
		}
		return r.withKey(r.primary, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, false, func(public crypto.PublicKey) error { return r.verifyAttestation(r.primary, issuer, public) })
	})
}

func (r *runner) observeCredentialMetadata(step string) error {
	for _, reference := range []byte{0x80, 0x81} {
		response, err := r.featureCommand(step, iso7816.Command{Ins: 0xf7, P2: reference, Le: -1})
		if err != nil {
			return err
		}
		if !response.IsSuccess() {
			return response.Err()
		}
		fields, err := iso7816.ParseAllTLV(response.Data)
		if err != nil {
			return err
		}
		counters := iso7816.FindTag(fields, 6)
		if counters == nil || len(counters.Value) != 2 {
			return fmt.Errorf("credential retry metadata missing")
		}
		if step == "factory-retries-after-reset" && !bytes.Equal(counters.Value, []byte{3, 3}) {
			return fmt.Errorf("reset did not restore 3/3 retry state")
		}
		if err = r.observe(step+"-counters", map[string]any{"reference": fmt.Sprintf("%02X", reference), "maximum": int(counters.Value[0]), "remaining": int(counters.Value[1])}); err != nil {
			return err
		}
	}
	return nil
}

func qualificationUserSlots() []piv.Slot {
	slots := []piv.Slot{0x9a, 0x9c, 0x9d, 0x9e}
	for slot := piv.Slot(0x82); slot <= 0x95; slot++ {
		slots = append(slots, slot)
	}
	return slots
}

func qualificationFactoryManagementKey() []byte {
	return []byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}
}
