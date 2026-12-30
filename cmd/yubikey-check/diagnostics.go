package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// featureCommand reports statuses without classifying an unmeasured firmware as qualified.
func (r *runner) featureCommand(step string, command iso7816.Command) (*iso7816.Response, error) {
	r.phase = step
	response, err := r.client.Execute(&command)
	if err != nil {
		return response, err
	}
	if err = r.observe(step, map[string]any{"status": fmt.Sprintf("%04X", response.StatusWord()), "response_length": len(response.Data)}); err != nil {
		return response, err
	}
	return response, nil
}

func (r *runner) featureRead(step string, tag uint) ([]byte, error) {
	data, err := r.client.GetData(tag)
	status := uint16(0x9000)
	if err != nil {
		var direct bool
		status, direct = piv.CommandResponseStatus(err)
		if !direct {
			return nil, err
		}
	}
	if observeErr := r.observe(step, map[string]any{"selector": fmt.Sprintf("%X", tag), "status": fmt.Sprintf("%04X", status), "response_length": len(data)}); observeErr != nil {
		return nil, observeErr
	}
	return data, nil
}

func (r *runner) diagnosticsStage() error {
	if err := r.runCase("object-status-before-pin", 0, 0, func() error {
		if err := r.reconnect(true); err != nil {
			return err
		}
		return r.standardObjectStatuses("unverified")
	}); err != nil {
		return err
	}
	if err := r.runCase("object-status-after-pin", 0, 0, func() error {
		if err := r.verify(); err != nil {
			return err
		}
		return r.standardObjectStatuses("verified")
	}); err != nil {
		return err
	}
	if err := r.runCase("short-and-full-aid-selection", 0, 0, func() error {
		for _, aid := range []struct {
			name  string
			value []byte
		}{
			{"piv-short", []byte{0xa0, 0, 0, 3, 8}}, {"piv-full", []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}},
			{"otp-short", []byte{0xa0, 0, 0, 5, 0x27}}, {"otp-full", []byte{0xa0, 0, 0, 5, 0x27, 0x20, 1}},
		} {
			for _, le := range []int{-1, 256} {
				if err := r.connect(true); err != nil {
					return err
				}
				response, err := r.featureCommand(fmt.Sprintf("%s-le-%d", aid.name, le), iso7816.Command{Ins: 0xa4, P1: 4, Data: aid.value, Le: le})
				if err != nil {
					return err
				}
				if response.IsSuccess() {
					if err := r.selectedPublicResponse(aid.name, response.Data); err != nil {
						return err
					}
					ins := byte(0xfd)
					controlLe := 256
					if aid.name == "otp-short" || aid.name == "otp-full" {
						ins = 0x03
						controlLe = -1
					}
					if _, err = r.featureCommand("selected-applet-control", iso7816.Command{Ins: ins, Le: controlLe}); err != nil {
						return err
					}
				}
				if err := r.identifyConnection(); err != nil {
					return err
				}
			}
		}
		return r.reconnect(true)
	}); err != nil {
		return err
	}
	return r.runCase("object-list-seeded-certificate", r.primary, piv.AlgECCP256, func() error {
		return r.withKey(r.primary, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, false, func(public crypto.PublicKey) (result error) {
			der, err := qualificationCertificate(public)
			if err != nil {
				return err
			}
			if err = r.authenticate(); err != nil {
				return err
			}
			if err = r.client.PutCertificate(r.primary, der); err != nil {
				return err
			}
			defer func() {
				if r.stopped != nil || r.client == nil {
					return
				}
				got, readErr := r.client.ReadCertificate(r.primary)
				if readErr != nil || !bytes.Equal(got, der) {
					result = errors.Join(result, fmt.Errorf("certificate ownership unverified before cleanup"))
					return
				}
				if authErr := r.authenticate(); authErr != nil {
					result = errors.Join(result, authErr)
					return
				}
				result = errors.Join(result, r.client.DeleteCertificate(r.primary))
			}()
			if err = r.reconnect(true); err != nil {
				return err
			}
			inventory, response, err := r.listObjects()
			if err != nil {
				return err
			}
			tag, _ := piv.ObjectIDForSlot(r.primary)
			found := false
			for _, obj := range inventory.Objects {
				if obj.Tag == fmt.Sprintf("%X", tag) && obj.Present {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("seeded certificate missing from object list")
			}
			got, err := r.client.ReadCertificate(r.primary)
			if err != nil {
				return err
			}
			if !bytes.Equal(got, der) {
				return fmt.Errorf("seeded certificate readback differs")
			}
			if err = r.artifact("object-list.json", response); err != nil {
				return err
			}
			r.current.Certificate = "PASS"
			return r.observe("object-list", map[string]any{"entries": len(inventory.Objects), "seeded_certificate_found": found, "source": "diag-object-list"})
		})
	})
}

func (r *runner) standardObjectStatuses(prefix string) error {
	selectors := []uint{0x5fc102, 0x5fc107, 0x0101, 0x0100, 0x0102, 0x0500, 0x6010, 0x6011, 0x3001, 0x6030, 0x9000, 0x5fc104, 0x5fc106, 0x5fc10c, 0x5fc122, 0x5fc123, 0x5fc103, 0x5fc108, 0x5fc109, 0x5fc121, 0x5fff02}
	for _, tag := range selectors {
		if _, err := r.featureRead(prefix+"-standard-object", tag); err != nil {
			return err
		}
	}
	if _, err := r.featureRead(prefix+"-attestation-ca", 0x5fff01); err != nil {
		return err
	}
	_, err := r.featureCommand(prefix+"-f9-metadata", iso7816.Command{Ins: 0xf7, P2: 0xf9, Le: -1})
	return err
}

func qualificationCertificate(public crypto.PublicKey) ([]byte, error) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "piv-go qualification disposable certificate"}, NotBefore: time.Unix(1704067200, 0), NotAfter: time.Unix(1893456000, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	return x509.CreateCertificate(rand.Reader, template, template, public, signer)
}

func (r *runner) selectedPublicResponse(name string, data []byte) error {
	observation := map[string]any{"applet": name, "response_length": len(data)}
	if (name == "otp-short" || name == "otp-full") && len(data) >= 3 {
		if len(data) == 6 && fmt.Sprintf("%d.%d.%d", data[0], data[1], data[2]) == r.opt.firmware {
			observation["response_data"] = fmt.Sprintf("%X", data)
		}
		observation["otp_version"] = fmt.Sprintf("%d.%d.%d", data[0], data[1], data[2])
	}
	if name == "piv-short" || name == "piv-full" {
		if fmt.Sprintf("%X", data) == "61114F0600001000010079074F05A000000308" {
			observation["response_data"] = fmt.Sprintf("%X", data)
		}
		var findAID func([]byte, int)
		findAID = func(data []byte, depth int) {
			if depth > 3 {
				return
			}
			fields, err := iso7816.ParseAllTLV(data)
			if err != nil {
				return
			}
			for _, field := range fields {
				if field.Tag == 0x4f && len(field.Value) <= 16 {
					observation["selected_aid"] = fmt.Sprintf("%X", field.Value)
				} else if field.Tag == 0x61 || field.Tag == 0x6f {
					findAID(field.Value, depth+1)
				}
			}
		}
		findAID(data, 0)
	}
	return r.observe("select-public-response", observation)
}
