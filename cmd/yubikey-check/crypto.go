package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const qualificationMessage = "piv-go hardware qualification with disposable keys"

var qualificationAlgorithms = []byte{
	piv.AlgECCP256, piv.AlgECCP384, piv.AlgRSA1024, piv.AlgRSA2048,
	piv.AlgRSA3072, piv.AlgRSA4096, piv.AlgEd25519, piv.AlgX25519,
}

// cryptoStage exercises managed creation and import separately in primary and
// retired slots. withKey proves ownership and verifies cleanup for every case.
func (r *runner) cryptoStage() error {
	for _, slot := range []piv.Slot{r.primary, r.retired} {
		for _, algorithm := range qualificationAlgorithms {
			for _, imported := range []bool{false, true} {
				origin := "generated"
				if imported {
					origin = "imported"
				}
				id := fmt.Sprintf("crypto-%s-%02X-%s", slot, algorithm, origin)
				if err := r.runCase(id, slot, algorithm, func() error {
					return r.withKey(slot, algorithm, piv.PinPolicyOnce, piv.TouchPolicyNever, imported, func(public crypto.PublicKey) error {
						if err := r.verify(); err != nil {
							return err
						}
						if err := r.cryptoPrivateOperation("after-reconnect", slot, algorithm, public); err != nil {
							return err
						}
						if cryptoAgreementAlgorithm(algorithm) {
							return r.agreementCases(slot, algorithm, public)
						}
						return nil
					})
				}); err != nil {
					return err
				}
			}
		}
	}
	// PIN Always is an additional policy. Keep it separate from the import matrix
	// so one failed policy case does not hide the tested algorithm and origin.
	for _, slot := range []piv.Slot{r.primary, r.retired} {
		for _, algorithm := range []byte{piv.AlgECCP256, piv.AlgECCP384, piv.AlgX25519} {
			for _, imported := range []bool{false, true} {
				id := fmt.Sprintf("agreement-always-%s-%02X-imported-%t", slot, algorithm, imported)
				if err := r.runCase(id, slot, algorithm, func() error {
					return r.withKey(slot, algorithm, piv.PinPolicyAlways, piv.TouchPolicyNever, imported, func(public crypto.PublicKey) error {
						return r.agreementPINAlways(slot, algorithm, public)
					})
				}); err != nil {
					return err
				}
			}
		}
	}
	// The preceding case must have proved that the retired slot is empty.
	return r.runCase("agreement-empty-slot", r.retired, piv.AlgECCP256, func() error {
		peer, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return errors.New("could not generate the agreement peer")
		}
		if err := r.verify(); err != nil {
			return err
		}
		_, _, err = r.agreementProbe("empty-slot", r.retired, piv.AlgECCP256, peer.PublicKey().Bytes(), nil, "canonical")
		return err
	})
}

func cryptoAgreementAlgorithm(algorithm byte) bool {
	return algorithm == piv.AlgECCP256 || algorithm == piv.AlgECCP384 || algorithm == piv.AlgX25519
}

func (r *runner) cryptoPrivateOperation(step string, slot piv.Slot, algorithm byte, public crypto.PublicKey) error {
	if algorithm == piv.AlgX25519 {
		peer, want, err := cryptoAgreementPeer(algorithm, public)
		if err != nil {
			return err
		}
		defer clear(want)
		r.phase = step + "-sdk-x25519"
		got, err := r.client.CalculateSecret(slot, peer)
		defer clear(got)
		if err != nil {
			return r.cryptoOperationResult(step, "sdk-x25519", err, false, len(peer), len(got))
		}
		return r.cryptoOperationResult(step, "sdk-x25519", nil, cryptoEqual(got, want), len(peer), len(got))
	}
	digest := sha256.Sum256([]byte(qualificationMessage))
	switch key := public.(type) {
	case *rsa.PublicKey:
		for _, scheme := range []string{"pkcs1-v1.5", "pss"} {
			var options piv.RSASignOptions = piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256}
			if scheme == "pss" {
				options = piv.RSAPSSOptions{Hash: crypto.SHA256, MGF1Hash: crypto.SHA256, SaltLength: sha256.Size}
			}
			r.phase = step + "-rsa-" + scheme
			signature, err := r.client.SignRSA(algorithm, slot, key, digest[:], options)
			verified := false
			if err == nil {
				if scheme == "pss" {
					verified = rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: sha256.Size}) == nil
				} else {
					verified = rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) == nil
				}
			}
			if err := r.cryptoOperationResult(step, "rsa-"+scheme, err, verified, len(digest), len(signature)); err != nil {
				return err
			}
		}
		return nil
	case *ecdsa.PublicKey:
		r.phase = step + "-ecdsa"
		signature, err := r.client.SignECDSA(algorithm, slot, key, digest[:])
		return r.cryptoOperationResult(step, "ecdsa", err, err == nil && ecdsa.VerifyASN1(key, digest[:], signature), len(digest), len(signature))
	case ed25519.PublicKey:
		return r.cryptoEd25519(step, slot, key)
	case *piv.OpaquePublicKey:
		if algorithm == piv.AlgEd25519 {
			return r.cryptoEd25519(step, slot, ed25519.PublicKey(key.Raw))
		}
	}
	return errors.New("unexpected public-key type for the private operation")
}

func (r *runner) cryptoEd25519(step string, slot piv.Slot, public ed25519.PublicKey) error {
	if len(public) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key")
	}
	for _, message := range [][]byte{nil, []byte(qualificationMessage)} {
		r.phase = step + "-ed25519"
		signature, err := r.client.Sign(piv.AlgEd25519, slot, message, piv.RSASignHashNone)
		if err := r.cryptoOperationResult(step, "ed25519", err, err == nil && ed25519.Verify(public, message, signature), len(message), len(signature)); err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) cryptoOperationResult(step, operation string, operationErr error, verified bool, inputLength, outputLength int) error {
	status := iso7816.SwSuccess
	if operationErr != nil {
		var ok bool
		status, ok = iso7816.StatusWordFromError(operationErr)
		if !ok {
			return errors.New("private operation failed without a card status")
		}
	}
	if err := r.observe(step, map[string]any{"operation": operation, "status": fmt.Sprintf("%04X", status), "input_length": inputLength, "output_length": outputLength, "verified": verified}); err != nil {
		return err
	}
	if operationErr != nil {
		return fmt.Errorf("private operation rejected with %04X: %w", status, errRejected)
	}
	if !verified {
		return errors.New("private-operation result failed host verification")
	}
	if r.current != nil {
		if operation == "sdk-x25519" {
			r.current.Agreement = "PASS"
		} else {
			r.current.Signature = "PASS"
		}
	}
	return nil
}

func cryptoEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var different byte
	for i := range a {
		different |= a[i] ^ b[i]
	}
	return different == 0
}
