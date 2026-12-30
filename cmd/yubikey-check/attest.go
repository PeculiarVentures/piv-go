package main

import (
	"crypto"
	"crypto/x509"
	"fmt"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (r *runner) attestationIssuer() (*x509.Certificate, error) {
	data, err := r.client.GetData(0x5fff01)
	if err != nil {
		return nil, err
	}
	der, err := piv.ParseCertificateObjectDER(data)
	if err != nil {
		return nil, err
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("attestation issuer parse: %w", err)
	}
	if err = r.observe("attestation-ca", map[string]any{"certificate_length": len(der), "algorithm": issuer.PublicKeyAlgorithm.String(), "signature_algorithm": issuer.SignatureAlgorithm.String()}); err != nil {
		return nil, err
	}
	metadata, err := r.featureCommand("f9-metadata", iso7816.Command{Ins: 0xf7, P2: 0xf9, Le: -1})
	if err != nil {
		return nil, err
	}
	if !metadata.IsSuccess() {
		return nil, metadata.Err()
	}
	fields, err := iso7816.ParseAllTLV(metadata.Data)
	if err != nil {
		return nil, err
	}
	algorithm, template := iso7816.FindTag(fields, 1), iso7816.FindTag(fields, 4)
	if algorithm == nil || len(algorithm.Value) != 1 || template == nil {
		return nil, fmt.Errorf("F9 metadata lacks algorithm or public template")
	}
	payload := append(iso7816.EncodeTLV(0x80, algorithm.Value), iso7816.EncodeTLV(0x7f49, template.Value)...)
	public, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, payload))
	if err != nil {
		return nil, err
	}
	if !piv.PublicKeysEqual(public, issuer.PublicKey) {
		return nil, fmt.Errorf("F9 metadata public key differs from attestation CA")
	}
	return issuer, nil
}

func (r *runner) attestStage() error {
	var issuer *x509.Certificate
	if err := r.runCase("attestation-ca-and-f9", 0, 0, func() error { var err error; issuer, err = r.attestationIssuer(); return err }); err != nil {
		return err
	}
	for _, slot := range []piv.Slot{r.primary, r.retired} {
		slot := slot
		if err := r.runCase("attestation-empty-"+slot.String(), slot, 0, func() error {
			if err := r.empty(slot); err != nil {
				return err
			}
			response, err := r.featureCommand("attest-empty", iso7816.Command{Ins: 0xf9, P1: byte(slot), Le: -1})
			if err != nil {
				return err
			}
			if response.IsSuccess() {
				return fmt.Errorf("empty slot unexpectedly attested")
			}
			return nil
		}); err != nil {
			return err
		}
		if err := r.runCase("attestation-generated-"+slot.String(), slot, piv.AlgECCP256, func() error {
			return r.withKey(slot, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, false, func(public crypto.PublicKey) error { return r.verifyAttestation(slot, issuer, public) })
		}); err != nil {
			return err
		}
		if err := r.runCase("attestation-imported-"+slot.String(), slot, piv.AlgECCP256, func() error {
			return r.withKey(slot, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, true, func(public crypto.PublicKey) error {
				response, err := r.featureCommand("attest-imported", iso7816.Command{Ins: 0xf9, P1: byte(slot), Le: -1})
				if err != nil {
					return err
				}
				if response.IsSuccess() {
					return fmt.Errorf("imported slot unexpectedly attested")
				}
				return nil
			})
		}); err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) verifyAttestation(slot piv.Slot, issuer *x509.Certificate, public crypto.PublicKey) error {
	response, err := r.featureCommand("attest-generated", iso7816.Command{Ins: 0xf9, P1: byte(slot), Le: -1})
	if err != nil {
		return err
	}
	if !response.IsSuccess() {
		return response.Err()
	}
	leaf, err := x509.ParseCertificate(response.Data)
	if err != nil {
		return err
	}
	// CheckSignature allows the device's actual CA constraints while verifying the signature.
	if err = issuer.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		return fmt.Errorf("attestation signature invalid: %w", err)
	}
	if !piv.PublicKeysEqual(leaf.PublicKey, public) {
		return fmt.Errorf("attestation public key differs")
	}
	extensions := make([]map[string]any, 0)
	for _, extension := range leaf.Extensions {
		switch extension.Id.String() {
		case "1.3.6.1.4.1.41482.3.3", "1.3.6.1.4.1.41482.3.8", "1.3.6.1.4.1.41482.3.9":
			extensions = append(extensions, map[string]any{"oid": extension.Id.String(), "value": fmt.Sprintf("%X", extension.Value)})
		}
	}
	return r.observe("attestation-verified", map[string]any{"signature_verified": true, "public_key_matched": true, "extensions": extensions})
}
