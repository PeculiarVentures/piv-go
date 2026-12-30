package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (r *runner) touchStage() error {
	for _, algorithm := range []byte{piv.AlgECCP256, piv.AlgRSA2048, piv.AlgX25519} {
		for _, pinPolicy := range []byte{piv.PinPolicyOnce, piv.PinPolicyAlways} {
			for _, touchPolicy := range []byte{piv.TouchPolicyAlways, piv.TouchPolicyCached} {
				id := fmt.Sprintf("touch-%02X-pin-%02X-touch-%02X", algorithm, pinPolicy, touchPolicy)
				if err := r.runCase(id, r.retired, algorithm, func() error {
					return r.withKey(r.retired, algorithm, pinPolicy, touchPolicy, false, func(public crypto.PublicKey) error {
						return r.touchPolicyCases(r.retired, algorithm, pinPolicy, touchPolicy, public)
					})
				}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// touchOperation validates every successful signature or agreement and records
// elapsed time even when the card refuses. A refused operation is an observation
// in policy probes, while transport failures stop the run.
func (r *runner) touchOperation(step string, slot piv.Slot, algorithm byte, public crypto.PublicKey) (uint16, error) {
	r.phase = step
	start := time.Now()
	var output []byte
	var err error
	verified := false
	inputLength := sha256.Size
	if algorithm == piv.AlgX25519 {
		peer, want, peerErr := cryptoAgreementPeer(algorithm, public)
		if peerErr != nil {
			return 0, peerErr
		}
		defer clear(want)
		inputLength = len(peer)
		output, err = r.client.CalculateSecret(slot, peer)
		verified = err == nil && cryptoEqual(output, want)
		defer clear(output)
	} else {
		digest := sha256.Sum256([]byte(qualificationMessage))
		switch key := public.(type) {
		case *ecdsa.PublicKey:
			output, err = r.client.SignECDSA(algorithm, slot, key, digest[:])
			verified = err == nil && ecdsa.VerifyASN1(key, digest[:], output)
		case *rsa.PublicKey:
			output, err = r.client.SignRSA(algorithm, slot, key, digest[:], piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256})
			verified = err == nil && rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], output) == nil
		default:
			return 0, errors.New("unsupported touch test public key")
		}
	}
	status := iso7816.SwSuccess
	if err != nil {
		var ok bool
		status, ok = iso7816.StatusWordFromError(err)
		if !ok {
			return 0, errors.New("touch operation failed without a card status")
		}
	}
	if err := r.observe(step, map[string]any{"status": fmt.Sprintf("%04X", status), "elapsed_ms": time.Since(start).Milliseconds(), "input_length": inputLength, "output_length": len(output), "verified": verified}); err != nil {
		return status, err
	}
	if status == iso7816.SwSuccess && !verified {
		return status, errors.New("touch operation failed host verification")
	}
	if verified && r.current != nil {
		if algorithm == piv.AlgX25519 {
			r.current.Agreement = "PASS"
		} else {
			r.current.Signature = "PASS"
		}
	}
	return status, nil
}

func (r *runner) touchPolicyCases(slot piv.Slot, algorithm, pinPolicy, touchPolicy byte, public crypto.PublicKey) error {
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.touch("Leave the card untouched for the timeout control.", false); err != nil {
		return err
	}
	_, err := r.touchOperation("touch-timeout", slot, algorithm, public)
	if err != nil {
		return err
	}
	// In the PIN Always case this deliberately retries without VERIFY. The
	// evidence shows whether a missed touch consumed the previous verification.
	if err := r.touch("Touch the selected card when it flashes for the retry.", true); err != nil {
		return err
	}
	status, err := r.touchOperation("touch-after-timeout-without-new-verify", slot, algorithm, public)
	if err != nil {
		return err
	}
	if status != iso7816.SwSuccess {
		// The firmware may consume PIN Always on timeout. Preserve that result,
		// then use a new VERIFY to collect the independent cache controls.
		if err := r.verify(); err != nil {
			return err
		}
		if err := r.touch("Touch the selected card after a fresh PIN verification.", true); err != nil {
			return err
		}
		status, err = r.touchOperation("touch-after-timeout-with-fresh-verify", slot, algorithm, public)
		if err != nil {
			return err
		}
		if status != iso7816.SwSuccess {
			return fmt.Errorf("operation with touch and fresh verification rejected: %w", errRejected)
		}
	}
	if pinPolicy == piv.PinPolicyAlways {
		if err := r.touch("Touch the selected card for the PIN Always consumption control.", true); err != nil {
			return err
		}
		if _, err := r.touchOperation("touch-after-success-without-new-verify", slot, algorithm, public); err != nil {
			return err
		}
	}
	if touchPolicy == piv.TouchPolicyAlways {
		if err := r.verify(); err != nil {
			return err
		}
		if err := r.touch("Leave the card untouched to check that Always needs another touch.", false); err != nil {
			return err
		}
		_, err := r.touchOperation("touch-always-next-operation", slot, algorithm, public)
		return err
	}
	// Start an independently verified Cached sequence because the preceding PIN
	// Always consumption control may have used the cached touch differently.
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.touch("Touch the selected card to begin the cached-touch sequence.", true); err != nil {
		return err
	}
	status, err = r.touchOperation("cached-initial", slot, algorithm, public)
	if err != nil {
		return err
	}
	if status != iso7816.SwSuccess {
		return fmt.Errorf("cached operation with touch rejected: %w", errRejected)
	}
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.touch("Leave the card untouched for the cached repeat.", false); err != nil {
		return err
	}
	if _, err := r.touchOperation("cached-same-slot", slot, algorithm, public); err != nil {
		return err
	}
	if err := r.client.Select(); err != nil {
		return err
	}
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.touch("Leave the card untouched after repeated PIV SELECT.", false); err != nil {
		return err
	}
	if _, err := r.touchOperation("cached-after-select", slot, algorithm, public); err != nil {
		return err
	}
	if err := r.reconnect(false); err != nil {
		return err
	}
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.touch("Leave the card untouched after reconnect without reset.", false); err != nil {
		return err
	}
	if _, err := r.touchOperation("cached-after-reconnect", slot, algorithm, public); err != nil {
		return err
	}
	if pinPolicy == piv.PinPolicyOnce && algorithm == piv.AlgECCP256 {
		if err := r.touchCrossSlot(slot, algorithm, public); err != nil {
			return err
		}
	}
	// Use a new touch for the expiry control so the 16-second interval is measured
	// from a successful private operation, independently of setup and reopens.
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.touch("Touch the selected card before the 16-second expiry control.", true); err != nil {
		return err
	}
	status, err = r.touchOperation("cached-expiry-start", slot, algorithm, public)
	if err != nil {
		return err
	}
	if status != iso7816.SwSuccess {
		return fmt.Errorf("cached expiry setup rejected: %w", errRejected)
	}
	if err := r.observe("cached-expiry-wait", map[string]any{"milliseconds": 16000, "backend": map[bool]string{true: "pcsc", false: "sim"}[r.physical]}); err != nil {
		return err
	}
	if err := r.wait(16 * time.Second); err != nil {
		return err
	}
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.touch("Leave the card untouched after the 16-second pause.", false); err != nil {
		return err
	}
	if _, err := r.touchOperation("cached-after-16-seconds", slot, algorithm, public); err != nil {
		return err
	}
	// Separately test a PC/SC reset while the cache should still be active.
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.touch("Touch the selected card before the card-reset control.", true); err != nil {
		return err
	}
	status, err = r.touchOperation("cached-reset-start", slot, algorithm, public)
	if err != nil {
		return err
	}
	if status != iso7816.SwSuccess {
		return fmt.Errorf("cached reset setup rejected: %w", errRejected)
	}
	if err := r.reconnect(true); err != nil {
		return err
	}
	if err := r.verify(); err != nil {
		return err
	}
	if err := r.touch("Leave the card untouched after the PC/SC card reset.", false); err != nil {
		return err
	}
	_, err = r.touchOperation("cached-after-card-reset", slot, algorithm, public)
	return err
}

func (r *runner) touchCrossSlot(slot piv.Slot, algorithm byte, public crypto.PublicKey) error {
	// Prepare both keys before acquiring the touch, so generation and ownership
	// checks cannot accidentally use most of the 15-second cache window.
	return r.withKey(r.primary, algorithm, piv.PinPolicyOnce, piv.TouchPolicyCached, false, func(other crypto.PublicKey) error {
		if err := r.verify(); err != nil {
			return err
		}
		if err := r.touch("Touch the selected card for the cross-slot cached-touch control.", true); err != nil {
			return err
		}
		status, err := r.touchOperation("cached-cross-slot-start", slot, algorithm, public)
		if err != nil {
			return err
		}
		if status != iso7816.SwSuccess {
			return fmt.Errorf("cross-slot setup rejected: %w", errRejected)
		}
		if err := r.touch("Leave the card untouched for the other Cached slot.", false); err != nil {
			return err
		}
		_, err = r.touchOperation("cached-other-slot", r.primary, algorithm, other)
		return err
	})
}
