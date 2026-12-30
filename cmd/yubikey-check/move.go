package main

import (
	"errors"

	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (r *runner) moveStage() error {
	return r.runCase("move-owned-keys", r.primary, piv.AlgECCP256, func() (result error) {
		if err := r.empty(r.primary); err != nil {
			return err
		}
		if err := r.empty(r.retired); err != nil {
			return err
		}
		_, err := r.createKey(r.primary, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, false)
		if err != nil {
			return err
		}
		defer func() {
			for _, slot := range []piv.Slot{r.primary, r.retired} {
				if _, owned := r.owned[slot]; owned {
					result = errors.Join(result, r.deleteKey(slot))
				}
			}
		}()
		// Never use F9, 9B or an unrelated user slot as an invalid reference.
		for _, move := range []struct {
			name                string
			source, destination piv.Slot
		}{
			{"invalid-destination", r.primary, 0},
			{"invalid-source", 0, r.retired},
			{"empty-destination", r.primary, r.retired},
			{"occupied-destination", r.retired, r.primary},
		} {
			if move.name == "occupied-destination" {
				if _, err = r.createKey(r.primary, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, false); err != nil {
					return err
				}
			}
			if err := r.checkMoveSlots(move.name + "-before"); err != nil {
				return err
			}
			if err := r.authenticate(); err != nil {
				return err
			}
			response, err := r.featureCommand("move-"+move.name, iso7816.Command{Ins: 0xf6, P1: byte(move.destination), P2: byte(move.source), Le: -1})
			if err != nil {
				return r.skipUnmodeled(err)
			}
			if response.IsSuccess() {
				if move.source == 0 || move.destination == 0 {
					return r.stop(errUncertain)
				}
				r.owned[move.destination] = r.owned[move.source]
				delete(r.owned, move.source)
			}
			if err := r.checkMoveSlots(move.name + "-after"); err != nil {
				return err
			}
			if err := r.reconnect(false); err != nil {
				return err
			}
			if err := r.checkMoveSlots(move.name + "-reopened"); err != nil {
				return err
			}
			if !response.IsSuccess() && move.name == "empty-destination" {
				return errRejected
			}
		}
		return nil
	})
}

// No certificates or standalone public objects are seeded for MOVE. Refuse
// cleanup if an unexpected object appears or either key's identity is unclear.
func (r *runner) checkMoveSlots(step string) error {
	for _, slot := range []piv.Slot{r.primary, r.retired} {
		key := r.owned[slot]
		if err := r.observe(step, map[string]any{"slot": slot.String(), "expect_key": key != nil}); err != nil {
			return err
		}
		if key == nil {
			if err := r.empty(slot); err != nil {
				return r.stop(errUncertain)
			}
			continue
		}
		if err := r.verifyKey(slot, key, 1); err != nil {
			return r.stop(errUncertain)
		}
		cert, err := piv.ObjectIDForSlot(slot)
		if err != nil {
			return err
		}
		pub, err := yubikey.PublicKeyObjectID(slot)
		if err != nil {
			return err
		}
		for _, tag := range []uint{cert, pub} {
			_, err := r.client.GetData(tag)
			if sw, ok := piv.CommandResponseStatus(err); !ok || sw != 0x6a82 {
				return r.stop(errUncertain)
			}
		}
	}
	return nil
}
