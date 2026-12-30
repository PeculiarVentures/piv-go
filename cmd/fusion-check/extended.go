package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/rsascheme"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// extendedEvidence records public outcomes. APDU payloads, key encodings and
// agreement secrets are deliberately absent from this record.
type extendedEvidence struct {
	Operation       string `json:"operation"`
	Status          string `json:"status"`
	SW              string `json:"sw,omitempty"`
	InputLength     int    `json:"input_length,omitempty"`
	OutputLength    int    `json:"output_length,omitempty"`
	Verified        bool   `json:"verified"`
	Components      int    `json:"components,omitempty"`
	PublicAvailable bool   `json:"public_available,omitempty"`
}

func (r *lifecycle) agree() error {
	rejected := false
	err := r.runAction(action{step: "agreement", phase: "agreement", result: &r.report.Agreement,
		apply: func(session *adapters.Session) error {
			if err := session.Client.VerifyPIN(r.cfg.Cred.PIN); err != nil {
				return err
			}
			pub, ok := r.public.(*ecdsa.PublicKey)
			if !ok {
				return qualifyFailure("SDK", "agreement requires an EC key")
			}
			cardPublic, err := pub.ECDH()
			if err != nil {
				return qualifyFailure("SDK", "EC public key conversion failed")
			}
			peer, err := cardPublic.Curve().GenerateKey(rand.Reader)
			if err != nil {
				return qualifyFailure("SDK", "synthetic peer generation failed")
			}
			want, err := peer.ECDH(cardPublic)
			if err != nil {
				return qualifyFailure("SDK", "host agreement failed")
			}
			defer clear(want)
			secret, res, err := agreementCommand(session.Client, r.tc, peer.PublicKey().Bytes())
			defer clear(secret)
			record := extendedEvidence{Operation: "agreement", Status: "rejected", InputLength: len(peer.PublicKey().Bytes()), OutputLength: len(secret)}
			if res != nil {
				record.SW = fmt.Sprintf("%04X", res.StatusWord())
			}
			if err == nil {
				record.Verified = bytes.Equal(secret, want)
				record.Status = "success"
			}
			if emitErr := r.event("agreement", record); emitErr != nil {
				return emitErr
			}
			if err != nil {
				if res != nil && !res.IsSuccess() {
					rejected = true
					return nil
				}
				return err
			}
			if !record.Verified {
				return qualifyFailure("VERIFICATION", "card agreement differs from host peer")
			}
			return nil
		}, verify: func(_ *adapters.Session, observed slotObservation) error {
			if !sameSlotObservation(r.last, observed) {
				return qualifyFailure("VERIFICATION", "agreement changed the target state")
			}
			return nil
		},
	})
	if err == nil && rejected {
		r.report.Agreement = "REJECTED"
	}
	r.report.Signature = na
	return err
}

func agreementCommand(client *piv.Client, tc testCase, peer []byte) ([]byte, *iso7816.Response, error) {
	body := append([]byte{0x82, 0}, iso7816.EncodeTLV(0x85, peer)...)
	res, err := client.Execute(&iso7816.Command{Ins: 0x87, P1: tc.Alg, P2: byte(tc.Slot), Data: iso7816.EncodeTLV(0x7c, body), Le: 256})
	if err != nil {
		return nil, res, err
	}
	if err = res.Err(); err != nil {
		return nil, res, err
	}
	outer, rest, ok := guardTLV(res.Data, 0x7c)
	if !ok || len(rest) != 0 {
		return nil, res, qualifyFailure("VERIFICATION", "agreement response template is invalid")
	}
	secret, rest, ok := guardTLV(outer, 0x82)
	if !ok || len(rest) != 0 || len(secret) != guardAlgorithmSize(tc.Alg) {
		return nil, res, qualifyFailure("VERIFICATION", "agreement secret width is invalid")
	}
	return bytes.Clone(secret), res, nil
}

func (g *guard) allowAgreement(cmd *iso7816.Command) (guardAction, bool) {
	action := guardAction{kind: "agreement", template: 0x7c, component: 0x85}
	if !g.pinOK || g.signed || cmd.P1 != g.tc.Alg || cmd.P2 != byte(g.tc.Slot) || cmd.Le != 256 {
		return action, false
	}
	body, rest, ok := guardTLV(cmd.Data, 0x7c)
	if !ok || len(rest) != 0 || !bytes.HasPrefix(body, []byte{0x82, 0}) {
		return action, false
	}
	peer, rest, ok := guardTLV(body[2:], 0x85)
	return action, ok && len(rest) == 0 && len(peer) == guardAlgorithmSize(g.tc.Alg)*2+1 && peer[0] == 4
}

func (r *lifecycle) prepareSpecial() error {
	if piv.ValidateManagementKey(piv.AlgAES128, r.cfg.Cred.MGM) != nil || !validPIN(r.cfg.Cred.PIN) {
		return qualifyFailure("SDK", "active case credentials failed local validation")
	}
	r.report.Step = "preflight"
	if err := r.connection(true, func(s *adapters.Session, _ *guard, _ inventoryProfile) error {
		var err error
		r.before, err = r.readSlots(s, nil, "preflight", nil)
		return err
	}); err != nil {
		return err
	}
	r.last = r.before[r.tc.Slot]
	if !r.last.comparable() {
		return qualifyFailure("VERIFICATION", "target state is unverified")
	}
	if !r.last.empty() {
		r.report.Create = skipped
		return nil
	}
	return nil
}

func (r *lifecycle) runSpecialCase() error {
	if err := r.prepareSpecial(); err != nil {
		return err
	}
	if r.report.Create == skipped {
		return nil
	}
	switch r.tc.Mode {
	case "interrupt":
		return r.interruptedImport()
	case "direct-generate":
		return r.directGenerate()
	case "recovery":
		return r.generationRecovery()
	}
	return qualifyFailure("SDK", "unknown extended case")
}

func (r *lifecycle) reopenedState(step string) (slotObservation, error) {
	var observed slotObservation
	r.report.Step = step
	err := r.connection(true, func(s *adapters.Session, _ *guard, _ inventoryProfile) error {
		slots, err := r.readSlots(s, nil, step, nil)
		if err != nil {
			return err
		}
		if err = r.checkNeighbors(slots); err != nil {
			return err
		}
		observed = slots[r.tc.Slot]
		return nil
	})
	return observed, err
}

// clearSpecial removes only the container whose preflight was verified empty.
// It requires a fresh matching inventory, including all neighbor slots.
func (r *lifecycle) clearSpecial(expected slotObservation) error {
	r.report.Step = "cleanup-extended"
	if err := r.connection(true, func(s *adapters.Session, g *guard, _ inventoryProfile) error {
		slots, err := r.readSlots(s, nil, "cleanup-before", nil)
		if err != nil {
			return err
		}
		if err = r.checkNeighbors(slots); err != nil {
			return err
		}
		if !sameSlotObservation(expected, slots[r.tc.Slot]) {
			return qualifyFailure("VERIFICATION", "extended target changed before cleanup")
		}
		if err = g.phase("delete"); err != nil {
			return err
		}
		s.ManagementAlgorithm = piv.AlgAES128
		s.ManagementKey = r.cfg.Cred.MGM
		res, err := r.adapter.ResetSlotWithResult(s, r.tc.Slot)
		if err != nil {
			return err
		}
		if res.Outcome != adapters.KeyDeletionPhysical {
			return qualifyFailure("VERIFICATION", "extended cleanup did not establish deletion")
		}
		return nil
	}); err != nil {
		return err
	}
	final, err := r.reopenedState("cleanup-reopen")
	if err != nil {
		return err
	}
	if !final.empty() {
		return qualifyFailure("VERIFICATION", "extended cleanup left target data")
	}
	r.last = final
	r.report.Cleanup = pass
	r.report.Empty = pass
	r.report.Neighbors = pass
	r.report.Remaining = "NONE"
	return nil
}

func (r *lifecycle) interruptedImport() error {
	private, err := newSyntheticKey(r.tc.Alg)
	if err != nil {
		return err
	}
	r.report.Step = "interrupted-import"
	r.report.Remaining = "POSSIBLE_PARTIAL_IMPORT"
	err = r.connection(true, func(s *adapters.Session, g *guard, _ inventoryProfile) error {
		if err := g.phase("import"); err != nil {
			return err
		}
		s.ManagementAlgorithm = piv.AlgAES128
		s.ManagementKey = r.cfg.Cred.MGM
		return r.adapter.ImportKey(s, r.tc.Slot, r.tc.Alg, private, piv.PinPolicyDefault, piv.TouchPolicyDefault)
	})
	var failure *qualificationFailure
	if !errors.As(err, &failure) || failure.code != "PLANNED_INTERRUPTION" {
		if err != nil {
			return err
		}
		return qualifyFailure("VERIFICATION", "import completed before the planned interruption")
	}
	if err := r.event("interruption", extendedEvidence{Operation: "component-import", Status: "stopped-between-components", Components: r.tc.StopAfter}); err != nil {
		return err
	}
	observed, err := r.reopenedState("interrupted-import-reopen")
	if err != nil {
		return err
	}
	r.report.Create = pass
	r.report.Metadata = pass
	r.report.Public = pass
	r.report.Signature = na
	r.last = observed
	return r.clearSpecial(observed)
}

func (r *lifecycle) directGenerate() error {
	r.report.Step = "managed-generation-validation"
	policy := r.managedGenerationStatus()
	if err := r.event("host-policy", extendedEvidence{Operation: "managed-generate", Status: policy, Verified: policy != "host-refusal-unverified"}); err != nil {
		return err
	}
	r.report.Step = "direct-generate"
	r.report.Remaining = "POSSIBLE_KEY"
	var key crypto.PublicKey
	var response *iso7816.Response
	err := r.connection(true, func(s *adapters.Session, g *guard, _ inventoryProfile) error {
		if err := g.phase("direct-generate"); err != nil {
			return err
		}
		if err := s.Client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, r.cfg.Cred.MGM); err != nil {
			return err
		}
		var err error
		response, err = s.Client.Execute(&iso7816.Command{Ins: 0x47, P2: byte(r.tc.Slot), Data: []byte{0xac, 3, 0x80, 1, r.tc.Alg}, Le: 256})
		if err != nil {
			return err
		}
		if response.IsSuccess() {
			key, err = piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, append(bytes.Clone(response.Data), 0x71, 1, 0, 0xfe, 0)))
			if err != nil {
				return qualifyFailure("VERIFICATION", "direct generation returned an invalid public key")
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	record := extendedEvidence{Operation: "direct-generate", Status: "rejected", SW: fmt.Sprintf("%04X", response.StatusWord()), PublicAvailable: key != nil}
	if key != nil {
		record.Status = "success"
	}
	if err := r.event("generation", record); err != nil {
		return err
	}
	observed, err := r.reopenedState("direct-generate-reopen")
	if err != nil {
		return err
	}
	r.report.Metadata = pass
	r.report.Public = pass
	r.report.Create = pass
	if key == nil {
		r.report.Create = "REJECTED"
	}
	r.last = observed
	if key != nil {
		r.public = key
		if err := r.probePrivate(key); err != nil {
			return err
		}
	} else {
		r.report.Signature = na
	}
	if observed.empty() {
		r.report.Cleanup = pass
		r.report.Empty = pass
		r.report.Neighbors = pass
		r.report.Remaining = "NONE"
		return nil
	}
	return r.clearSpecial(observed)
}

// hostOnlyCard measures a refusal before transmission without contacting any card.
type hostOnlyCard struct{ transmitted bool }

func (c *hostOnlyCard) Transmit([]byte) ([]byte, error) {
	c.transmitted = true
	return nil, iso7816.ErrNotTransmitted
}
func (c *hostOnlyCard) Begin() error { return nil }
func (c *hostOnlyCard) End() error   { return nil }
func (c *hostOnlyCard) Close() error { return nil }
func (r *lifecycle) managedGenerationStatus() string {
	wire := &hostOnlyCard{}
	session := adapters.NewSession(piv.NewClient(wire), adapters.WithReaderName(r.cfg.Reader),
		adapters.WithManagementCredentials(piv.AlgAES128, make([]byte, 16)))
	if err := r.adapter.ValidateGenerationAlgorithm(session, r.tc.Alg); err != nil {
		return "host-refused-algorithm"
	}
	if piv.IsRetiredSlot(r.tc.Slot) {
		// GenerateKey selects PIV before entering its slot check. Call the
		// same preparation path directly to isolate host validation from
		// transaction setup. This transport cannot reach the device.
		err := r.adapter.PrepareGenerateKey(session, r.tc.Slot, r.tc.Alg)
		if err != nil && !wire.transmitted {
			return "host-refused-before-transmission"
		}
		return "host-refusal-unverified"
	}
	return "host-supported"
}

func (r *lifecycle) generationRecovery() error {
	// Managed generation is attempted exactly once. Any uncertain response is
	// followed only by inspection and a bounded private operation on a new connection.
	_, err := r.createKey()
	if err == nil {
		if err = r.sign("sign-generated"); err != nil {
			return err
		}
		return r.clearKey()
	}
	if classifyFailure(err).code != "TRANSPORT" || !r.generationLost || r.unmodeled {
		return err
	}
	if err := r.event("generation", extendedEvidence{Operation: "managed-generate", Status: "response-lost"}); err != nil {
		return err
	}
	observed, readErr := r.reopenedState("lost-response-reopen")
	if readErr != nil {
		return readErr
	}
	r.last = observed
	r.report.Create = pass
	r.report.Metadata = pass
	r.report.Public = na
	want := slotMetadata{byte(r.tc.Slot), 0x05, r.tc.Alg, 0x55}
	if observed.keyMetadata == nil || *observed.keyMetadata != want {
		return qualifyFailure("VERIFICATION", "lost-response inventory does not establish a matching generation container")
	}
	var recovered crypto.PublicKey
	for _, view := range []readReply{observed.mirror, observed.standard} {
		if view.sw == 0x9000 && len(view.data) > 2 {
			if key, e := piv.ParseManagedPublicKeyObject(view.data); e == nil {
				recovered = key
				break
			}
		}
	}
	if err := r.probePrivate(recovered); err != nil {
		return err
	}
	// The key is the only object created since the verified-empty preflight.
	// Cleanup is explicit and occurs after preserving the recovery observations.
	return r.clearSpecial(observed)
}

func (r *lifecycle) probePrivate(public crypto.PublicKey) error {
	r.report.Step = "private-operation-after-reopen"
	return r.connection(true, func(s *adapters.Session, g *guard, _ inventoryProfile) error {
		if err := g.phase("sign"); err != nil {
			return err
		}
		if err := s.Client.VerifyPIN(r.cfg.Cred.PIN); err != nil {
			return err
		}
		if public != nil {
			err := signAndVerify(s.Client, r.tc, public, []byte("piv-go Fusion recovery test"))
			status := "success"
			if err != nil {
				status = "failed"
			}
			if emitErr := r.event("private-operation", extendedEvidence{Operation: "signature", Status: status, Verified: err == nil, PublicAvailable: true}); emitErr != nil {
				return emitErr
			}
			if err == nil {
				r.report.Signature = pass
			}
			return err
		}
		// No public key can be reconstructed from the missing generation response.
		// Record a private-operation response separately from verified signature use.
		block, err := rsascheme.EncodePKCS1v15(guardAlgorithmSize(r.tc.Alg), crypto.SHA256, make([]byte, 32))
		if err != nil {
			return err
		}
		value, err := s.Client.Authenticate(r.tc.Alg, r.tc.Slot, block)
		record := extendedEvidence{Operation: "signature", Status: "rejected"}
		if err == nil {
			record.OutputLength = len(value)
			record.Status = "success-without-public-verification"
		}
		if status, ok := iso7816.StatusWordFromError(err); ok {
			record.SW = fmt.Sprintf("%04X", status)
		}
		if emitErr := r.event("private-operation", record); emitErr != nil {
			return emitErr
		}
		if err != nil {
			return err
		}
		if record.OutputLength != guardAlgorithmSize(r.tc.Alg) {
			return qualifyFailure("VERIFICATION", "private operation returned an invalid response width")
		}
		r.report.Signature = "UNVERIFIED"
		return nil
	})
}
