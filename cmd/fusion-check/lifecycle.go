package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	pass    = "PASS"
	fail    = "FAIL"
	notRun  = "NOT_RUN"
	skipped = "SKIPPED"
	na      = "NA"
)

type qualificationFailure struct{ code, message string }

func (e *qualificationFailure) Error() string { return e.message }

func qualifyFailure(code, message string) *qualificationFailure {
	return &qualificationFailure{code: code, message: message}
}

// Never carry external error text or response data into output.
func classifyFailure(err error) *qualificationFailure {
	if err == nil {
		return nil
	}
	var safe *qualificationFailure
	var credential *piv.CredentialRejectedError
	var end *piv.TransactionEndError
	switch {
	case errors.Is(err, errStopMarker):
		return qualifyFailure("STOP_MARKER", "persistent stop protection could not be established")
	case errors.Is(err, errGuardTrace):
		return qualifyFailure("OUTPUT", "writing the redacted event failed")
	case errors.Is(err, errGuardTransport), errors.Is(err, errCardTransport), errors.As(err, &end):
		return qualifyFailure("TRANSPORT", "card exchange or transaction failed")
	case errors.As(err, &safe):
		return safe
	case errors.As(err, &credential):
		return qualifyFailure("AUTHORIZATION", "the card rejected a planned credential presentation")
	case errors.Is(err, errGuardPolicy):
		return qualifyFailure("GUARD", "the command did not match the transport policy")
	case errors.Is(err, piv.ErrInvalidSignatureResponse):
		return qualifyFailure("VERIFICATION", "the card returned an invalid signature response")
	}
	if _, ok := iso7816.StatusWordFromError(err); ok {
		return qualifyFailure("TARGET_REFUSED", "the card rejected a command")
	}
	return qualifyFailure("SDK", "the SDK did not confirm the requested operation")
}

type slotSet map[piv.Slot]slotObservation

type stageState struct {
	serial []byte
	limits *retryLimits
}

type lifecycle struct {
	cfg            runConfig
	tc             testCase
	adapter        *safenet.Adapter
	report         result
	state          *stageState
	before         slotSet
	last           slotObservation
	public         crypto.PublicKey
	cert           []byte
	generationLost bool
	unmodeled      bool
}

type stepEvidence struct {
	Step    string `json:"step"`
	Slot    string `json:"slot,omitempty"`
	Outcome string `json:"outcome"`
	MGM     int    `json:"mgm"`
	Failure string `json:"failure,omitempty"`
}

func runCase(cfg runConfig, tc testCase) (result, error) {
	r := lifecycle{
		cfg: cfg, tc: tc, adapter: safenet.NewAdapter(), state: cfg.State,
		report: result{
			Create: notRun, Metadata: notRun, Public: notRun, Signature: notRun,
			Certificate: na, Cleanup: notRun, Empty: notRun, Neighbors: notRun, Remaining: "NONE",
		},
	}
	if tc.Certificates {
		r.report.Certificate = notRun
	}
	if cfg.Open == nil || cfg.Emit == nil {
		r.report.Failure = "SDK"
		return r.report, qualifyFailure("SDK", "case configuration is incomplete")
	}
	if r.state == nil {
		r.state = &stageState{}
	}
	if len(r.state.serial) == 0 && len(cfg.Serial) != 0 {
		r.state.serial = bytes.Clone(cfg.Serial)
	}
	var err error
	if tc.Mode == "reset-token" {
		err = r.runTokenReset()
	} else if tc.Mode == "interrupt" || tc.Mode == "direct-generate" || tc.Mode == "recovery" {
		err = r.runSpecialCase()
	} else if tc.Slot == 0 {
		r.report.Create, r.report.Signature, r.report.Cleanup, r.report.Empty, r.report.Neighbors = na, na, na, na, na
		err = r.runInventory()
	} else {
		err = r.runActiveCase()
	}
	if err != nil {
		safe := classifyFailure(err)
		if r.unmodeled {
			safe = qualifyFailure("UNMODELED", "the simulator did not model the planned operation")
		}
		r.report.Failure = safe.code
		if eventErr := r.stepEvent(fail); eventErr != nil {
			return r.report, eventErr
		}
		return r.report, safe
	}
	r.report.Step = ""
	return r.report, nil
}

func (r *lifecycle) event(kind string, data any) error {
	if err := r.cfg.Emit(kind, data); err != nil {
		return qualifyFailure("OUTPUT", "writing the redacted event failed")
	}
	return nil
}

func (r *lifecycle) stepEvent(outcome string) error {
	var slot string
	if r.tc.Slot != 0 {
		slot = r.tc.Slot.String()
	}
	return r.event("step", stepEvidence{
		Step: r.report.Step, Slot: slot, Outcome: outcome, MGM: r.report.MGM, Failure: r.report.Failure,
	})
}

func (r *lifecycle) connection(active bool, fn func(*adapters.Session, *guard, inventoryProfile) error) error {
	mgm, err := withInventoryConnection(r.cfg, r.tc, func(session *adapters.Session, g *guard) error {
		if err := verifyInventoryIdentity(session.Client, &r.state.serial); err != nil {
			return err
		}
		defer func() {
			if g.generateResponseLost {
				r.generationLost = true
			}
			if g.unmodeled {
				r.unmodeled = true
			}
		}()
		profile, err := readInventoryProfile(session.Client, !active || r.tc.Certificates)
		if err != nil {
			return err
		}
		if active {
			if profile.Admin != "v4.00" || !r.adapter.SupportsRetiredSlots(session) {
				return qualifyFailure("PROFILE", "the reader and card did not establish the Fusion v4.00 profile")
			}
			if r.tc.Certificates && profile.Label != "Fusion NFC PIV" {
				return qualifyFailure("PROFILE", "certificate checks require the qualified Fusion NFC PIV label")
			}
			limits, err := readRetryLimits(session.Client)
			if err != nil {
				return err
			}
			if !limits.full() {
				return qualifyFailure("COUNTER", "credential retry counters are below their configured limits")
			}
			if r.state.limits == nil {
				r.state.limits = &limits
			} else if *r.state.limits != limits {
				return qualifyFailure("COUNTER", "credential retry limits changed during the case")
			}
		}
		return fn(session, g, profile)
	})
	r.report.MGM += mgm
	return err
}

func (r *lifecycle) readSlots(session *adapters.Session, g *guard, step string, inventory *inventoryPass) (slotSet, error) {
	slots := make(slotSet, len(fusionSlots))
	for _, slot := range fusionSlots {
		o, readErr := readSlotObservation(session.Client, slot, inventory == nil || inventory.profile.adminSelected)
		slots[slot] = o
		evidence := o.evidence(step)
		if inventory != nil {
			if readErr == nil && inventory.recognized {
				readErr = sdkInventoryEvidence(r.adapter, session, g, o, &evidence)
			}
			inventory.evidence[slot] = evidence
		}
		if err := r.event("snapshot", evidence); err != nil {
			return slots, err
		}
		if readErr != nil {
			return slots, readErr
		}
	}
	return slots, nil
}

func (r *lifecycle) runInventory() error {
	r.report.Metadata, r.report.Public = fail, fail
	var visits [2]inventoryPass
	var visitErr error
	for index, step := range []string{"inventory", "inventory-reopen"} {
		r.report.Step = step
		if err := r.stepEvent("BEGIN"); err != nil {
			return err
		}
		visit := &visits[index]
		visit.evidence = make(map[piv.Slot]snapshotEvidence, len(fusionSlots))
		visitErr = r.connection(false, func(session *adapters.Session, g *guard, profile inventoryProfile) error {
			visit.profile = profile
			visit.recognized = profile.Admin == "v4.00" && r.adapter.SupportsRetiredSlots(session)
			if err := r.event("profile", profile); err != nil {
				return err
			}
			var readErr error
			if profile.adminSelected {
				visit.limits, readErr = readRetryLimits(session.Client)
			}
			if err := r.event("retry-limits", visit.limits); err != nil {
				return err
			}
			if readErr != nil {
				return readErr
			}
			visit.slots, readErr = r.readSlots(session, g, step, visit)
			return readErr
		})
		if visitErr != nil {
			break
		}
		if err := r.stepEvent("OBSERVED"); err != nil {
			return err
		}
	}
	audit := auditInventory(visits[0], visits[1])
	if err := r.event("inventory-audit", audit); err != nil {
		return err
	}
	if visitErr != nil {
		return visitErr
	}
	r.report.Step = "inventory-validation"
	if audit.Profile != "verified" {
		return qualifyFailure("PROFILE", "the Fusion v4.00 profile did not match across both inventory reads")
	}
	if audit.Counters != "full" && audit.Counters != "below configured limits" {
		return qualifyFailure("COUNTER", "credential retry counters were unavailable or changed between inventory reads")
	}
	for _, slot := range audit.Slots {
		if len(slot.Issues) != 0 {
			return qualifyFailure("VERIFICATION", "slot inventory was incomplete or inconsistent")
		}
	}
	r.report.Metadata, r.report.Public = pass, pass
	if r.cfg.ShowSerial != nil {
		r.cfg.ShowSerial(bytes.Clone(r.state.serial))
	}
	return r.stepEvent(pass)
}

func (r *lifecycle) checkNeighbors(slots slotSet) error {
	for _, slot := range fusionSlots {
		if slot == r.tc.Slot {
			continue
		}
		if !slots[slot].comparable() || !sameSlotObservation(r.before[slot], slots[slot]) {
			r.report.Neighbors = fail
			return qualifyFailure("VERIFICATION", fmt.Sprintf("neighbor slot %s is unreadable or changed", slot))
		}
	}
	return nil
}

func (r *lifecycle) runActiveCase() error {
	r.report.Step = "preflight"
	if err := piv.ValidateManagementKey(piv.AlgAES128, r.cfg.Cred.MGM); err != nil ||
		len(r.cfg.Cred.PIN) == 0 || len(r.cfg.Cred.PIN) > 8 {
		return qualifyFailure("SDK", "active case credentials failed local validation")
	}
	if err := r.stepEvent("BEGIN"); err != nil {
		return err
	}
	err := r.connection(true, func(session *adapters.Session, _ *guard, _ inventoryProfile) error {
		var err error
		r.before, err = r.readSlots(session, nil, r.report.Step, nil)
		return err
	})
	if err != nil {
		return err
	}
	r.last = r.before[r.tc.Slot]
	if !r.last.comparable() {
		return qualifyFailure("VERIFICATION", "target metadata or public views could not be verified")
	}
	if !r.last.empty() {
		if r.last.conflictingPublic() {
			return qualifyFailure("VERIFICATION", "target public views are unreadable or conflict")
		}
		r.report.Create = skipped
		return r.stepEvent(skipped)
	}
	if err := r.checkNeighbors(r.before); err != nil {
		return err
	}
	if err := r.stepEvent(pass); err != nil {
		return err
	}
	certificates, err := r.createKey()
	if err != nil {
		return err
	}
	if r.tc.Mode == "agreement" {
		if err := r.agree(); err != nil {
			return err
		}
	} else if err := r.sign("sign"); err != nil {
		return err
	}
	if r.tc.Certificates {
		if err := r.certificateLifecycle(certificates); err != nil {
			return err
		}
	}
	return r.clearKey()
}

type action struct {
	step, phase string
	result      *string
	mutates     bool
	uncertain   string
	apply       func(*adapters.Session) error
	verify      func(*adapters.Session, slotObservation) error
}

func (r *lifecycle) runAction(a action) error {
	r.report.Step = a.step
	if err := r.stepEvent("BEGIN"); err != nil {
		return err
	}
	if err := r.applyAction(a); err != nil {
		if *a.result == notRun || !a.mutates {
			*a.result = fail
		}
		return err
	}
	return r.stepEvent(pass)
}

func (r *lifecycle) applyAction(a action) error {
	var immediate slotObservation
	priorRemaining := r.report.Remaining
	priorMGM := r.report.MGM
	err := r.connection(true, func(session *adapters.Session, g *guard, _ inventoryProfile) error {
		current, err := r.actionSnapshot(session, "before-"+a.step, a.mutates)
		if err != nil {
			return err
		}
		if !sameSlotObservation(r.last, current) {
			return qualifyFailure("VERIFICATION", "target slot changed before the planned operation")
		}
		switch {
		case r.public == nil && !current.empty():
			return qualifyFailure("VERIFICATION", "target slot is no longer empty")
		case r.public != nil:
			if err := r.verifyInstalled(session, current, r.cert, false); err != nil {
				return err
			}
		}
		if err := g.phase(a.phase); err != nil {
			return err
		}
		if a.mutates {
			r.report.Remaining = a.uncertain
			session.ManagementAlgorithm = piv.AlgAES128
			session.ManagementKey = r.cfg.Cred.MGM
		}
		if err := a.apply(session); err != nil {
			return err
		}
		if err := g.phase("read"); err != nil {
			return err
		}
		immediate, err = r.actionSnapshot(session, "after-"+a.step, false)
		if err != nil {
			return err
		}
		return a.verify(session, immediate)
	})
	if err != nil {
		if a.mutates && (r.report.MGM == priorMGM || classifyFailure(err).code == "AUTHORIZATION") {
			r.report.Remaining = priorRemaining
		}
		return err
	}
	wantMGM := 0
	if a.mutates {
		wantMGM = 1
	}
	if r.report.MGM-priorMGM != wantMGM {
		return qualifyFailure("VERIFICATION", "the operation used an unexpected number of management authentications")
	}
	if err := r.stepEvent(pass); err != nil {
		return err
	}

	r.report.Step = a.step + "-reopen"
	if err := r.stepEvent("BEGIN"); err != nil {
		return err
	}
	err = r.connection(true, func(session *adapters.Session, _ *guard, _ inventoryProfile) error {
		reopened, err := r.actionSnapshot(session, r.report.Step, a.mutates)
		if err != nil {
			return err
		}
		if !sameSlotObservation(immediate, reopened) {
			return qualifyFailure("VERIFICATION", "target slot changed after reopening")
		}
		if err := a.verify(session, reopened); err != nil {
			return err
		}
		r.last = reopened
		return nil
	})
	if err != nil {
		return err
	}
	*a.result = pass
	// Cleanup is confirmed only after reopening and comparing all neighbors.
	// Preserve this result even if the final event cannot be written.
	if a.phase == "delete" || a.phase == "reset-slot" {
		r.report.Neighbors = pass
		r.report.Remaining = "NONE"
	}
	return nil
}

func (r *lifecycle) actionSnapshot(session *adapters.Session, step string, neighbors bool) (slotObservation, error) {
	if neighbors {
		slots, err := r.readSlots(session, nil, step, nil)
		if err != nil {
			return slotObservation{}, err
		}
		return slots[r.tc.Slot], r.checkNeighbors(slots)
	}
	observed, err := readSlotObservation(session.Client, r.tc.Slot, true)
	if err != nil {
		return observed, err
	}
	return observed, r.event("snapshot", observed.evidence(step))
}

func (r *lifecycle) verifyInstalled(session *adapters.Session, observed slotObservation, cert []byte, recordCreation bool) error {
	origin := byte(0xAA)
	if r.tc.Generate {
		origin = 0x55
	}
	want := slotMetadata{byte(r.tc.Slot), 0x05, r.tc.Alg, origin}
	if observed.keyMetadata == nil || *observed.keyMetadata != want {
		if recordCreation {
			r.report.Metadata = fail
		}
		return qualifyFailure("VERIFICATION", "target key metadata does not match its planned algorithm and origin")
	}
	if recordCreation {
		r.report.Metadata = pass
	}
	if err := verifyOwnedPublic(observed, r.public, cert); err != nil {
		if recordCreation {
			r.report.Public = fail
		}
		return err
	}
	resolved, err := r.adapter.ReadPublicKey(session, r.tc.Slot)
	if err != nil {
		if recordCreation {
			r.report.Public = fail
		}
		classified := classifyFailure(err)
		if classified.code == "TRANSPORT" || classified.code == "GUARD" || classified.code == "OUTPUT" {
			return classified
		}
		return qualifyFailure("VERIFICATION", "SDK public key readback failed")
	}
	expectedSPKI, expectedErr := x509.MarshalPKIXPublicKey(r.public)
	gotSPKI, gotErr := x509.MarshalPKIXPublicKey(resolved)
	if expectedErr != nil || gotErr != nil || !bytes.Equal(expectedSPKI, gotSPKI) {
		if recordCreation {
			r.report.Public = fail
		}
		return qualifyFailure("VERIFICATION", "SDK public key SPKI differs from the test key")
	}
	if recordCreation {
		r.report.Public = pass
	}
	return nil
}
