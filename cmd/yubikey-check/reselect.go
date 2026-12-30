package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (r *runner) reselectStage() error {
	for _, policy := range []byte{piv.PinPolicyOnce, piv.PinPolicyAlways} {
		policy := policy
		if err := r.runCase(fmt.Sprintf("reselect-pin-policy-%02x", policy), r.primary, piv.AlgECCP256, func() error {
			return r.withKey(r.primary, piv.AlgECCP256, policy, piv.TouchPolicyNever, false, func(public crypto.PublicKey) error {
				for _, boundary := range []string{"control", "piv", "piv-twice", "unknown-aid", "version-piv", "otp", "management", "reconnect", "reset"} {
					if err := r.reconnect(true); err != nil {
						return err
					}
					if err := r.verify(); err != nil {
						return err
					}
					if err := r.selectionBoundary(boundary); err != nil {
						return err
					}
					if err := r.reselectSign(boundary+"-first", public); err != nil {
						return err
					}
					if policy == piv.PinPolicyAlways {
						if err := r.reselectSign(boundary+"-second", public); err != nil {
							return err
						}
					}
				}
				return nil
			})
		}); err != nil {
			return err
		}
	}
	if err := r.runCase("reselect-protected-object", 0, 0, func() error {
		for _, boundary := range []string{"control", "piv", "otp", "management", "reconnect", "reset"} {
			if err := r.reconnect(true); err != nil {
				return err
			}
			if err := r.verify(); err != nil {
				return err
			}
			if err := r.selectionBoundary(boundary); err != nil {
				return err
			}
			if _, err := r.featureRead(boundary+"-protected-read", 0x5fc109); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return r.runCase("reselect-management-write", 0, 0, func() (result error) {
		const object = uint(piv.ObjectCHUID)
		_, err := r.client.GetData(object)
		if err == nil {
			return fmt.Errorf("management probe object is occupied: %w", errRejected)
		}
		if !iso7816.IsStatus(err, 0x6a82) {
			return err
		}
		var ownedValue []byte
		defer func() {
			if r.stopped != nil || r.client == nil || ownedValue == nil {
				return
			}
			got, err := r.client.GetData(object)
			if err != nil || !bytes.Equal(got, ownedValue) {
				result = errors.Join(result, fmt.Errorf("management object ownership unverified"))
				return
			}
			if err := r.authenticate(); err != nil {
				result = errors.Join(result, err)
				return
			}
			if err = r.client.PutData(object, []byte{0x53, 0}); err != nil {
				result = errors.Join(result, err)
				return
			}
			if _, err = r.client.GetData(object); !iso7816.IsStatus(err, 0x6a82) {
				result = errors.Join(result, fmt.Errorf("probe object cleanup unverified"))
				return
			}
			r.probeObject = false
			r.current.Cleanup, r.current.Empty = "PASS", "PASS"
		}()
		for index, boundary := range []string{"control", "piv", "otp", "management", "reconnect", "reset"} {
			if err := r.reconnect(true); err != nil {
				return err
			}
			if err := r.authenticate(); err != nil {
				return err
			}
			if err := r.selectionBoundary(boundary); err != nil {
				return err
			}
			value := []byte{0x53, 1, byte(index + 1)}
			r.probeObject = true
			err := r.client.PutData(object, value)
			status := uint16(0x9000)
			if err != nil {
				var ok bool
				status, ok = piv.CommandResponseStatus(err)
				if !ok {
					return err
				}
			}
			if err := r.observe(boundary+"-management-write", map[string]any{"selector": "5FC102", "status": fmt.Sprintf("%04X", status)}); err != nil {
				return err
			}
			if status != 0x9000 && ownedValue == nil {
				r.probeObject = false
			}
			if status == 0x9000 {
				ownedValue = value
				got, err := r.client.GetData(object)
				if err != nil {
					return err
				}
				if !bytes.Equal(got, value) {
					return fmt.Errorf("management probe readback differs")
				}
			}
		}
		return nil
	})
}

func (r *runner) selectionBoundary(boundary string) error {
	selectCommand := func(aid []byte) error {
		_, err := r.featureCommand("select-"+boundary, iso7816.Command{Ins: 0xa4, P1: 4, Data: aid, Le: 256})
		return err
	}
	piv := []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}
	switch boundary {
	case "control":
		return nil
	case "reconnect":
		if err := r.observe("reconnect-control", map[string]any{"commands": "reconnect, SELECT PIV, GET VERSION, GET SERIAL"}); err != nil {
			return err
		}
		return r.reconnect(false)
	case "reset":
		return r.reconnect(true)
	case "unknown-aid":
		return selectCommand([]byte{0xa0, 0, 0, 0, 0})
	case "version-piv":
		if _, err := r.featureCommand("version-before-select", iso7816.Command{Ins: 0xfd, Le: 256}); err != nil {
			return err
		}
	case "otp":
		if err := selectCommand([]byte{0xa0, 0, 0, 5, 0x27, 0x20, 1}); err != nil {
			return err
		}
	case "management":
		if err := selectCommand([]byte{0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17}); err != nil {
			return err
		}
	}
	if err := selectCommand(piv); err != nil {
		return err
	}
	if boundary == "piv-twice" {
		return selectCommand(piv)
	}
	return nil
}

func (r *runner) reselectSign(step string, public crypto.PublicKey) error {
	key, ok := public.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("reselect probe key is not EC")
	}
	digest := sha256.Sum256([]byte("piv-go authorization qualification"))
	signature, err := r.client.SignECDSA(piv.AlgECCP256, r.primary, key, digest[:])
	status := uint16(0x9000)
	if err != nil {
		var direct bool
		status, direct = iso7816.StatusWordFromError(err)
		if !direct {
			return err
		}
	}
	if strings.HasPrefix(step, "control-first") && err != nil {
		return fmt.Errorf("control signature refused with %04X", status)
	}
	verified := err == nil && ecdsa.VerifyASN1(key, digest[:], signature)
	if err == nil && !verified {
		return fmt.Errorf("authorization probe signature invalid")
	}
	return r.observe(step, map[string]any{"status": fmt.Sprintf("%04X", status), "signature_verified": verified})
}
