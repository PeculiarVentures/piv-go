package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func (r *lifecycle) createKey() ([2][]byte, error) {
	var certificates [2][]byte
	var private crypto.Signer
	phase := "import"
	if r.tc.Generate {
		phase = "generate"
	} else {
		var err error
		private, err = newSyntheticKey(r.tc.Alg)
		if err != nil {
			return certificates, err
		}
		if r.tc.Certificates {
			for index := range certificates {
				certificates[index], err = createSyntheticCertificate(private, int64(index+1))
				if err != nil {
					return certificates, err
				}
			}
		}
	}
	err := r.runAction(action{
		step: phase, phase: phase, result: &r.report.Create, mutates: true, uncertain: "POSSIBLE_KEY",
		apply: func(session *adapters.Session) error {
			if r.tc.Generate {
				key, err := r.adapter.GenerateKey(session, r.tc.Slot, r.tc.Alg, piv.PinPolicyDefault, piv.TouchPolicyDefault)
				if err != nil {
					return err
				}
				r.public = key
			} else {
				if err := r.adapter.ImportKey(session, r.tc.Slot, r.tc.Alg, private, piv.PinPolicyDefault, piv.TouchPolicyDefault); err != nil {
					return err
				}
				r.public = private.Public()
			}
			r.report.Create = pass
			return nil
		},
		verify: func(session *adapters.Session, observed slotObservation) error {
			return r.verifyInstalled(session, observed, nil, true)
		},
	})
	if err == nil {
		r.report.Remaining = "OWNED_KEY"
	}
	return certificates, err
}

func newSyntheticKey(alg byte) (crypto.Signer, error) {
	var key crypto.Signer
	var err error
	switch alg {
	case piv.AlgECCP256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case piv.AlgECCP384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case piv.AlgRSA2048:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case piv.AlgRSA3072:
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		return nil, qualifyFailure("SDK", "unsupported synthetic import algorithm")
	}
	if err != nil {
		return nil, qualifyFailure("SDK", "generation of the synthetic import key failed")
	}
	return key, nil
}

func (r *lifecycle) sign(step string) error {
	return r.runAction(action{
		step: step, phase: "sign", result: &r.report.Signature,
		apply: func(session *adapters.Session) error {
			if err := session.Client.VerifyPIN(r.cfg.Cred.PIN); err != nil {
				return err
			}
			message := []byte("piv-go Fusion qualification/" + r.tc.Stage + "/" + r.tc.Slot.String() + "/" + step)
			return signAndVerify(session.Client, r.tc, r.public, message)
		},
		verify: func(_ *adapters.Session, observed slotObservation) error {
			if !sameSlotObservation(r.last, observed) {
				return qualifyFailure("VERIFICATION", "target changed after the planned signature")
			}
			return nil
		},
	})
}

func signAndVerify(client *piv.Client, tc testCase, public crypto.PublicKey, message []byte) error {
	digest := sha256.Sum256(message)
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		input := digest[:]
		if tc.Alg == piv.AlgECCP384 {
			wide := sha512.Sum384(message)
			input = wide[:]
		}
		signature, err := client.SignECDSA(tc.Alg, tc.Slot, key, input)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(key, input, signature) {
			return qualifyFailure("VERIFICATION", "host verification of the ECDSA signature failed")
		}
	case *rsa.PublicKey:
		opts := piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256}
		signature, err := client.SignRSA(tc.Alg, tc.Slot, key, digest[:], opts)
		if err != nil {
			return err
		}
		if err := piv.VerifyRSA(key, digest[:], signature, opts); err != nil {
			return qualifyFailure("VERIFICATION", "host verification of the RSA signature failed")
		}
	default:
		return qualifyFailure("SDK", "unsupported test signing key")
	}
	return nil
}

func (r *lifecycle) clearKey() error {
	phase := "delete"
	remove := r.adapter.DeleteKeyWithResult
	if r.tc.ResetSlot {
		phase = "reset-slot"
		remove = r.adapter.ResetSlotWithResult
	}
	err := r.runAction(action{
		step: phase, phase: phase, result: &r.report.Cleanup, mutates: true, uncertain: "POSSIBLE_KEY",
		apply: func(session *adapters.Session) error {
			res, err := remove(session, r.tc.Slot)
			if err != nil {
				return err
			}
			if res.Outcome != adapters.KeyDeletionPhysical || res.PrivateKeyState != adapters.SlotStateAbsent {
				return qualifyFailure("VERIFICATION", "SDK deletion result did not establish physical removal")
			}
			r.report.Cleanup = pass
			return nil
		},
		verify: func(_ *adapters.Session, observed slotObservation) error {
			if !observed.empty() {
				r.report.Empty = fail
				return qualifyFailure("VERIFICATION", "deleted slot metadata and both public views are not confirmed empty")
			}
			r.report.Empty = pass
			return nil
		},
	})
	if err == nil {
		r.report.Remaining = "NONE"
	}
	return err
}

func createSyntheticCertificate(signer crypto.Signer, serial int64) ([]byte, error) {
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "piv-go Fusion qualification"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		return nil, qualifyFailure("SDK", "synthetic certificate creation failed")
	}
	return der, nil
}

func (r *lifecycle) certificateLifecycle(certs [2][]byte) error {
	if err := r.changeCertificate("install", certs[0]); err != nil {
		return err
	}
	if err := r.changeCertificate("renew", certs[1]); err != nil {
		return err
	}
	if err := r.changeCertificate("remove-cert", nil); err != nil {
		return err
	}
	return r.sign("sign-after-remove")
}

func (r *lifecycle) changeCertificate(phase string, der []byte) error {
	err := r.runAction(action{
		step: phase, phase: phase, result: &r.report.Certificate, mutates: true, uncertain: "POSSIBLE_KEY_AND_CERTIFICATE",
		apply: func(session *adapters.Session) error {
			changed, err := r.adapter.ApplyCertificateChange(session, r.tc.Slot, der)
			if err != nil {
				return err
			}
			if !changed {
				return qualifyFailure("VERIFICATION", "SDK reported no certificate change")
			}
			return nil
		},
		verify: func(session *adapters.Session, observed slotObservation) error {
			if err := r.verifyInstalled(session, observed, der, false); err != nil {
				return err
			}
			got, err := r.adapter.ReadCertificate(session, r.tc.Slot)
			if der == nil {
				if len(got) != 0 || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					return qualifyFailure("VERIFICATION", "SDK certificate readback did not confirm removal")
				}
				return nil
			}
			if err != nil {
				return classifyFailure(err)
			}
			if !bytes.Equal(got, der) {
				return qualifyFailure("VERIFICATION", "SDK certificate export differs from the synthetic DER")
			}
			if r.report.Step == "install-reopen" {
				needed, err := r.adapter.CertificateChangeNeeded(session, r.tc.Slot, der)
				if err != nil {
					return classifyFailure(err)
				}
				if needed {
					return qualifyFailure("VERIFICATION", "the SDK did not recognize certificate A as unchanged")
				}
			}
			return nil
		},
	})
	if err != nil {
		r.report.Certificate = fail
		return err
	}
	r.cert = der
	r.report.Remaining = "OWNED_KEY"
	if der != nil {
		r.report.Remaining = "OWNED_KEY_AND_CERTIFICATE"
	}
	return nil
}
