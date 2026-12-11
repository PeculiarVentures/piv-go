package yubikey

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type replacementTestCard struct {
	*certificateStorage
	version          []byte
	serial           []byte
	metadataStatus   uint16
	publicPoint      []byte
	replacementPoint []byte
	generateError    error
	generateStatus   uint16
	generateChained  bool
	afterGenerate    func()
	generations      int
}

func newReplacementTestCard(t *testing.T, slot piv.Slot, standard, standalone []byte) *replacementTestCard {
	t.Helper()
	key := fixedScalarP256Key()
	x, y := key.Curve.ScalarBaseMult([]byte{2})
	h := &replacementTestCard{
		certificateStorage: newCertificateStorageForSlot(t, slot, standard, standalone),
		version:            []byte{5, 4, 3}, serial: []byte{0, 0, 0, 42},
		metadataStatus:   iso7816.SwSuccess,
		publicPoint:      yubiKeyTestPoint(t),
		replacementPoint: internalutil.MustEncodeUncompressedPoint(key.Curve, x, y),
	}
	h.RegisterHandler(nil, func(card *emulator.Card, command []byte) ([]byte, error) {
		if !card.InTransaction {
			t.Fatalf("slot APDU outside a transaction: %X", command)
		}
		return nil, emulator.ErrUnhandled
	})
	h.RegisterINSHandler(0xFD, func(_ *emulator.Card, _ []byte) ([]byte, error) {
		if h.version == nil {
			return emulator.BuildResponse(nil, iso7816.SwInsNotSupported), nil
		}
		return emulator.BuildSuccessResponse(h.version), nil
	})
	h.RegisterINSHandler(0xF8, func(_ *emulator.Card, _ []byte) ([]byte, error) {
		return emulator.BuildSuccessResponse(h.serial), nil
	})
	h.RegisterINSHandler(0xF7, func(_ *emulator.Card, command []byte) ([]byte, error) {
		if command[3] != byte(slot) {
			t.Fatalf("metadata addressed wrong slot: %X", command)
		}
		return emulator.BuildResponse(encodeSlotMetadataTLV(piv.AlgECCP256, true, h.publicPoint), h.metadataStatus), nil
	})
	h.RegisterINSHandler(0x47, func(_ *emulator.Card, command []byte) ([]byte, error) {
		if command[3] != byte(slot) {
			t.Fatalf("generation addressed wrong slot: %X", command)
		}
		cmd, err := iso7816.ParseCommand(command)
		want := iso7816.EncodeTLV(0xAC, iso7816.EncodeTLV(0x80, []byte{piv.AlgECCP256}))
		if err != nil || !bytes.Equal(cmd.Data, want) {
			t.Fatalf("replacement must request on-card P-256 generation with default policies: %X, %v", command, err)
		}
		h.generations++
		if h.generateStatus != 0 {
			return emulator.BuildResponse(nil, h.generateStatus), nil
		}
		h.publicPoint = h.replacementPoint
		if h.afterGenerate != nil {
			h.afterGenerate()
		}
		if h.generateStatus != 0 {
			return emulator.BuildResponse(nil, h.generateStatus), nil
		}
		if h.generateError != nil {
			return nil, h.generateError
		}
		if h.generateChained {
			return emulator.BuildResponse(nil, 0x6101), nil
		}
		return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, h.replacementPoint))), nil
	})
	return h
}

func planReplacement(t *testing.T, adapter *Adapter, session *adapters.Session, slot piv.Slot) adapters.KeyDeletionPlan {
	t.Helper()
	plan, err := adapter.PlanKeyDeletionWithOptions(session, slot, adapters.KeyDeletionOptions{AllowReplacement: true})
	if err != nil || plan.Replacement == nil ||
		(plan.Strategy != adapters.KeyDeletionNativeOrReplacement && plan.Strategy != adapters.KeyDeletionReplacement) {
		t.Fatalf("replacement plan = %+v, %v", plan, err)
	}
	return plan
}

func TestReplacementDeletionSupportsUserSlotFamilies(t *testing.T) {
	slots := []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth}
	for slot := piv.Slot(0x82); slot <= 0x95; slot++ {
		slots = append(slots, slot)
	}
	oldKey := fixedScalarP256Key()
	publicData, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &oldKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	certData := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
	for _, slot := range slots {
		t.Run(slot.String(), func(t *testing.T) {
			h := newReplacementTestCard(t, slot, certData, publicData)
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			plan := planReplacement(t, a, s, slot)
			if !plan.Needed() || !plan.Replacement.IdentityObservable || plan.PrivateKeyState != adapters.SlotStatePresent {
				t.Fatalf("replacement plan = %+v", plan)
			}
			requireNoKeyMutation(t, h.Card)

			enqueueManagementAuth(h.Card)
			result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
			if err != nil || result.Outcome != adapters.KeyDeletionLogical || !result.Changed() ||
				result.PrivateKeyState != adapters.SlotStatePresent || h.generations != 1 {
				t.Fatalf("replacement result = %+v, generations=%d, err=%v", result, h.generations, err)
			}
			standard, _ := piv.ObjectIDForSlot(slot)
			standalone, _ := PublicKeyObjectID(slot)
			wantWrites := []uint{standalone, standard}
			if !slices.Equal(h.writes, wantWrites) || !bytes.Equal(h.objects[standard], iso7816.EncodeTLV(0x53, nil)) {
				t.Fatalf("slot objects were not cleared in order: %X, want %X", h.writes, wantWrites)
			}
			var mutations []byte
			for _, cmd := range h.TransmittedCommands {
				switch cmd[1] {
				case yubiKeyInsMoveKey, 0x47, 0xDB:
					mutations = append(mutations, cmd[1])
				}
			}
			if !slices.Equal(mutations, []byte{yubiKeyInsMoveKey, 0x47, 0xDB, 0xDB}) {
				t.Fatalf("replacement mutation order = %X", mutations)
			}
			if marker := parseReplacementMarker(slot, h.objects[standalone]); marker.kind != replacementVerified {
				t.Fatalf("missing verified replacement marker: %+v", marker)
			}
			if _, err := piv.ParseManagedPublicKeyObject(h.objects[standalone]); err == nil {
				t.Fatal("replacement was published as a managed public key")
			}

			h.TransmittedCommands = nil
			s = newYubiKeyPolicySession(h.Card) // Reconnect using only the state on the card.
			description, err := a.DescribeSlot(s, slot)
			if err != nil || description.KeyMetadataObservation != adapters.KeyMetadataPresent || !description.ReplacementKeyPresent || description.PublicKey != nil ||
				description.ManagedKeyState != adapters.SlotStateAbsent || description.KeyState != adapters.SlotStatePresent {
				t.Fatalf("replacement description = %+v, %v", description, err)
			}
			if _, err := a.ReadPublicKey(s, slot); !errors.Is(err, piv.ErrPublicKeyNotFound) {
				t.Fatalf("replacement public key = %v", err)
			}
			plan = planReplacement(t, a, s, slot)
			if plan.Needed() {
				t.Fatalf("confirmed repeat was planned as a write: %+v", plan)
			}
			result, err = a.ApplyPlannedKeyDeletion(s, slot, plan)
			if err != nil || result.Changed() || result.Outcome != adapters.KeyDeletionAlreadyLogical || result.PrivateKeyState != adapters.SlotStatePresent {
				t.Fatalf("repeat result = %+v, %v", result, err)
			}
			requireNoKeyMutation(t, h.Card)
		})
	}
}

func TestYubiKeyDeletionSelectsStrategyFromMoveKeyResponse(t *testing.T) {
	const slot = piv.SlotSignature
	lostMove := errors.New("MOVE KEY response lost")
	for _, tc := range []struct {
		name             string
		allowReplacement bool
		moveStatus       uint16
		moveError        error
		outcome          adapters.KeyDeletionOutcome
		wantErr          error
		partial          bool
	}{
		{name: "native with replacement consent", allowReplacement: true, moveStatus: iso7816.SwSuccess, outcome: adapters.KeyDeletionPhysical},
		{name: "instruction unsupported with consent", allowReplacement: true, moveStatus: iso7816.SwInsNotSupported, outcome: adapters.KeyDeletionLogical},
		{name: "class unsupported with consent", allowReplacement: true, moveStatus: iso7816.SwClaNotSupported, outcome: adapters.KeyDeletionLogical},
		{name: "instruction unsupported without consent", moveStatus: iso7816.SwInsNotSupported, wantErr: ErrKeyDeletionUnsupported},
		{name: "class unsupported without consent", moveStatus: iso7816.SwClaNotSupported, wantErr: ErrKeyDeletionUnsupported},
		{name: "security failure", allowReplacement: true, moveStatus: iso7816.SwSecurityNotSatisfied, wantErr: iso7816.StatusError(iso7816.SwSecurityNotSatisfied)},
		{name: "unknown slot", allowReplacement: true, moveStatus: iso7816.SwReferencedDataNotFound, wantErr: iso7816.StatusError(iso7816.SwReferencedDataNotFound)},
		{name: "unknown applet failure", allowReplacement: true, moveStatus: iso7816.SwUnknown, wantErr: iso7816.StatusError(iso7816.SwUnknown), partial: true},
		{name: "lost response", allowReplacement: true, moveError: lostMove, wantErr: lostMove, partial: true},
		{name: "transport error carrying unsupported status", allowReplacement: true, moveError: iso7816.StatusError(iso7816.SwInsNotSupported), wantErr: iso7816.StatusError(iso7816.SwInsNotSupported), partial: true},
		{name: "GET RESPONSE rejects after MOVE KEY", allowReplacement: true, moveStatus: 0x6101, wantErr: iso7816.StatusError(iso7816.SwInsNotSupported), partial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
			h := newReplacementTestCard(t, slot, cert, nil)
			h.version = []byte{5} // The version is malformed and cannot choose the strategy.
			h.RegisterINSHandler(yubiKeyInsMoveKey, func(_ *emulator.Card, command []byte) ([]byte, error) {
				if command[2] != 0xFF || command[3] != byte(slot) {
					t.Fatalf("MOVE KEY addressed the wrong destination or slot: %X", command)
				}
				if tc.moveError != nil {
					return nil, tc.moveError
				}
				return emulator.BuildResponse(nil, tc.moveStatus), nil
			})
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			plan, err := a.PlanKeyDeletionWithOptions(s, slot, adapters.KeyDeletionOptions{AllowReplacement: tc.allowReplacement})
			wantPlan := adapters.KeyDeletionNative
			if tc.allowReplacement {
				wantPlan = adapters.KeyDeletionNativeOrReplacement
			}
			if err != nil || plan.Strategy != wantPlan {
				t.Fatalf("plan = %+v, %v, want %s", plan, err, wantPlan)
			}
			requireNoKeyMutation(t, h.Card)
			enqueueManagementAuth(h.Card)
			result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
			var partial *adapters.SlotMutationError
			if !errors.Is(err, tc.wantErr) || result.Outcome != tc.outcome || errors.As(err, &partial) != tc.partial {
				t.Fatalf("result = %+v, err = %v, want %s, %v", result, err, tc.outcome, tc.wantErr)
			}
			if partial != nil && !partial.PrivateKeyMayHaveChanged {
				t.Fatalf("lost response reported a definite result: %+v", partial)
			}
			if (h.generations != 0) != (tc.outcome == adapters.KeyDeletionLogical) || (len(h.writes) != 0) != (tc.wantErr == nil) {
				t.Fatalf("generations = %d, writes = %X", h.generations, h.writes)
			}
			if tc.wantErr == ErrKeyDeletionUnsupported && !iso7816.IsStatus(err, tc.moveStatus) {
				t.Fatalf("unsupported error lost status: %v", err)
			}
			if findCommand(h.Card, yubiKeyInsMoveKey) == nil || findCommand(h.Card, 0x03) != nil || findCommand(h.Card, 0xFD) != nil {
				t.Fatalf("deletion used the wrong strategy evidence: %X", h.TransmittedCommands)
			}
		})
	}
}

func TestReplacementDeletionRequiresSupportedSlotAndOwnedStorage(t *testing.T) {
	for _, slot := range []piv.Slot{piv.SlotManagement, SlotAttestation, 0x81, 0x96} {
		t.Run(slot.String(), func(t *testing.T) {
			h := newReplacementTestCard(t, piv.SlotSignature, nil, nil)
			_, err := NewAdapter().PlanKeyDeletionWithOptions(newYubiKeyPolicySession(h.Card), slot, adapters.KeyDeletionOptions{AllowReplacement: true})
			if !errors.Is(err, piv.ErrUnsupportedSlot) || len(h.TransmittedCommands) != 0 {
				t.Fatalf("protected/unsupported slot accessed: %v, %X", err, h.TransmittedCommands)
			}
		})
	}
	for _, tc := range []struct {
		name       string
		slot       piv.Slot
		version    []byte
		readStatus uint16
		foreign    []byte
		want       error
	}{
		{"standalone read failure", piv.SlotAuthentication, []byte{5, 4, 3}, iso7816.SwSecurityNotSatisfied, nil, iso7816.StatusError(iso7816.SwSecurityNotSatisfied)},
		{"foreign standalone content", piv.SlotSignature, []byte{5, 4, 3}, 0, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x81, []byte("another-owner"))), piv.ErrMalformedPublicObject},
		{"marker copied from another slot", piv.SlotSignature, []byte{5, 4, 3}, 0, (replacementMarker{kind: replacementPending}).encode(piv.SlotAuthentication), piv.ErrMalformedPublicObject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReplacementTestCard(t, tc.slot, nil, tc.foreign)
			h.version = tc.version
			h.SetSuccessResponse(0x03, []byte{3, 4, 9, 0, 0, 0})
			tag, _ := PublicKeyObjectID(tc.slot)
			h.readError[tag] = tc.readStatus
			_, err := NewAdapter().PlanKeyDeletionWithOptions(newYubiKeyPolicySession(h.Card), tc.slot, adapters.KeyDeletionOptions{AllowReplacement: true})
			if !errors.Is(err, tc.want) || !bytes.Equal(tc.foreign, h.objects[tag]) {
				t.Fatalf("invalid target allowed: %v, want %v", err, tc.want)
			}
			requireNoKeyMutation(t, h.Card)
		})
	}
}

func TestReplacementDeletionRechecksTargetBeforeAuthentication(t *testing.T) {
	const slot = piv.SlotSignature
	cert := mustCreateYubiKeyTestCertificate(t)
	for _, tc := range []struct {
		name   string
		change func(*replacementTestCard)
	}{
		{"different serial", func(h *replacementTestCard) { h.serial = []byte{0, 0, 0, 20} }},
		{"different key", func(h *replacementTestCard) { h.publicPoint = h.replacementPoint }},
		{"new certificate", func(h *replacementTestCard) {
			h.objects[piv.ObjectCertDigitalSig] = iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, cert))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReplacementTestCard(t, slot, nil, nil)
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			plan := planReplacement(t, a, s, slot)
			tc.change(h)
			_, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
			if !errors.Is(err, adapters.ErrKeyDeletionPlanChanged) {
				t.Fatalf("changed plan result = %v", err)
			}
			requireNoKeyMutation(t, h.Card)
		})
	}
}

type deletionReadFailureCard struct {
	*emulator.Card
	prefix []byte
	err    error
}

func (c deletionReadFailureCard) Transmit(cmd []byte) ([]byte, error) {
	if bytes.HasPrefix(cmd, c.prefix) {
		return nil, c.err
	}
	return c.Card.Transmit(cmd)
}

func TestReplacementPlanRequiresDirectResponsesForAbsentEvidence(t *testing.T) {
	const slot = piv.SlotSignature
	for _, tc := range []struct {
		name   string
		prefix []byte
		status error
	}{
		{"unsupported metadata", []byte{0, 0xF7, 0, byte(slot)}, iso7816.StatusError(iso7816.SwInsNotSupported)},
		{"empty metadata", []byte{0, 0xF7, 0, byte(slot)}, iso7816.StatusError(iso7816.SwReferencedDataNotFound)},
		{"missing standalone", yubiKeyGetDataPrefix(signatureStandaloneTag), iso7816.StatusError(iso7816.SwFileNotFound)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReplacementTestCard(t, slot, nil, nil)
			s := newYubiKeyPolicySession(h.Card)
			s.Client = piv.NewClient(deletionReadFailureCard{Card: h.Card, prefix: tc.prefix, err: tc.status})
			plan, err := NewAdapter().PlanKeyDeletionWithOptions(s, slot, adapters.KeyDeletionOptions{AllowReplacement: true})
			if !errors.Is(err, tc.status) || plan.Needed() {
				t.Fatalf("transport failure produced a deletion plan: %+v, %v", plan, err)
			}
			requireNoKeyMutation(t, h.Card)
		})
	}
}

func TestReplacementDeletionPreservesPublicObjectsUntilGeneration(t *testing.T) {
	const slot = piv.SlotSignature
	connectionLost := errors.New("card connection lost")
	for _, tc := range []struct {
		name        string
		configure   func(*replacementTestCard)
		stage       string
		generations int
	}{
		{"failed management authentication", func(h *replacementTestCard) {
			h.EnqueueResponse(0x87, nil, iso7816.SwSecurityNotSatisfied)
		}, "", 0},
		{"marker storage unavailable", func(h *replacementTestCard) {
			h.readError[signatureStandaloneTag] = iso7816.SwWrongData
		}, "", 0},
		{"definite generation rejection", func(h *replacementTestCard) {
			h.generateStatus = iso7816.SwIncorrectP1P2
		}, "", 1},
		{"lost generation response", func(h *replacementTestCard) { h.generateError = connectionLost }, "generate replacement key", 1},
		{"unknown applet failure after generation", func(h *replacementTestCard) {
			h.afterGenerate = func() { h.generateStatus = iso7816.SwUnknown }
		}, "generate replacement key", 1},
		{"generation transport error carrying a status", func(h *replacementTestCard) {
			h.generateError = iso7816.StatusError(iso7816.SwInsNotSupported)
		}, "generate replacement key", 1},
		{"GET RESPONSE rejects after generation", func(h *replacementTestCard) { h.generateChained = true }, "generate replacement key", 1},
		{"metadata disagreement", func(h *replacementTestCard) {
			h.afterGenerate = func() { h.publicPoint = yubiKeyTestPoint(t) }
		}, "verify replacement key metadata", 1},
		{"lost metadata read", func(h *replacementTestCard) {
			h.afterGenerate = func() { h.metadataStatus = iso7816.SwSecurityNotSatisfied }
		}, "verify replacement key metadata", 1},
		{"failed marker write", func(h *replacementTestCard) {
			h.writeError[signatureStandaloneTag] = iso7816.SwSecurityNotSatisfied
		}, "persist replacement marker", 1},
		{"ignored marker write", func(h *replacementTestCard) {
			h.ignoreWrite[signatureStandaloneTag] = true
		}, "verify replacement marker", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
			key, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			h := newReplacementTestCard(t, slot, cert, key)
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			tc.configure(h)
			plan := planReplacement(t, a, s, slot)
			if tc.name == "marker storage unavailable" && !plan.Replacement.MarkerStorageUnavailable {
				t.Fatalf("known marker storage limit is missing in the plan: %+v", plan.Replacement)
			}
			enqueueManagementAuth(h.Card)
			result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
			var partial *adapters.SlotMutationError
			if err == nil || result.Changed() || h.generations != tc.generations ||
				errors.As(err, &partial) != (tc.stage != "") {
				t.Fatalf("result = %+v, generation count=%d, err=%v", result, h.generations, err)
			}
			if partial != nil && (partial.Stage != tc.stage || !partial.PrivateKeyMayHaveChanged) {
				t.Fatalf("unexpected partial error: %+v", partial)
			}
			if !bytes.Equal(h.objects[piv.ObjectCertDigitalSig], cert) || !bytes.Equal(h.objects[signatureStandaloneTag], key) {
				t.Fatalf("failure before verified marker changed the old records: %X", h.writes)
			}
			if tc.name == "definite generation rejection" && (!iso7816.IsStatus(err, h.generateStatus) || len(h.writes) != 0) {
				t.Fatalf("definite rejection lost the card status or wrote to storage: %v, writes=%X", err, h.writes)
			}
		})
	}
}

func TestReplacementDeletionResumesCleanupWithMatchingMarker(t *testing.T) {
	const slot = piv.SlotSignature
	cert := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
	h := newReplacementTestCard(t, slot, cert, nil)
	h.ignoreWrite[piv.ObjectCertDigitalSig] = true
	a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
	plan := planReplacement(t, a, s, slot)
	enqueueManagementAuth(h.Card)
	_, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
	var partial *adapters.SlotMutationError
	marker := bytes.Clone(h.objects[signatureStandaloneTag])
	if !errors.As(err, &partial) || !partial.PrivateKeyMayHaveChanged ||
		partial.Stage != "verify previous certificate and public data were cleared" ||
		parseReplacementMarker(slot, marker).kind != replacementVerified || h.generations != 1 {
		t.Fatalf("partial cleanup = %v, generations=%d, marker=%X", err, h.generations, marker)
	}
	delete(h.ignoreWrite, piv.ObjectCertDigitalSig)
	h.writes, h.TransmittedCommands = nil, nil
	plan = planReplacement(t, a, s, slot)
	if !plan.Needed() || plan.Strategy != adapters.KeyDeletionReplacement {
		t.Fatalf("cleanup retry plan = %+v", plan)
	}
	enqueueManagementAuth(h.Card)
	result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
	if err != nil || result.Outcome != adapters.KeyDeletionLogical || h.generations != 1 ||
		!slices.Equal(h.writes, []uint{piv.ObjectCertDigitalSig}) || !bytes.Equal(h.objects[signatureStandaloneTag], marker) ||
		findCommand(h.Card, yubiKeyInsMoveKey) != nil {
		t.Fatalf("cleanup retry = %+v, writes=%X, generations=%d, err=%v", result, h.writes, h.generations, err)
	}
}

func TestDeletionWithMetadataMissingPublicKeyUsesOnlyMoveKey(t *testing.T) {
	const slot = piv.SlotSignature
	cert := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
	key, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		status uint16
	}{
		{"instruction unsupported", iso7816.SwInsNotSupported},
		{"class unsupported", iso7816.SwClaNotSupported},
		{"native success", iso7816.SwSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReplacementTestCard(t, slot, cert, key)
			h.publicPoint = nil
			h.SetResponse(yubiKeyInsMoveKey, nil, tc.status)
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			plan, err := a.PlanKeyDeletionWithOptions(s, slot, adapters.KeyDeletionOptions{AllowReplacement: true})
			if err != nil || plan.Strategy != adapters.KeyDeletionNative || plan.PrivateKeyState != adapters.SlotStatePresent ||
				plan.Replacement == nil || plan.Replacement.IdentityObservable {
				t.Fatalf("expected a native-only deletion plan, got %+v, %v", plan, err)
			}
			requireNoKeyMutation(t, h.Card)
			enqueueManagementAuth(h.Card)
			result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
			if findCommand(h.Card, yubiKeyInsMoveKey) == nil || h.generations != 0 || findCommand(h.Card, 0x47) != nil {
				t.Fatalf("expected MOVE KEY as the only private-key command: %X", h.TransmittedCommands)
			}
			if tc.status == iso7816.SwSuccess {
				if err != nil || result.Strategy != adapters.KeyDeletionNative || result.Outcome != adapters.KeyDeletionPhysical ||
					!slices.Equal(h.writes, []uint{piv.ObjectCertDigitalSig, signatureStandaloneTag}) {
					t.Fatalf("native deletion = %+v, writes=%X, err=%v", result, h.writes, err)
				}
				return
			}
			var partial *adapters.SlotMutationError
			if !errors.Is(err, ErrKeyDeletionUnsupported) || !iso7816.IsStatus(err, tc.status) || errors.As(err, &partial) || result.Changed() ||
				findCommand(h.Card, 0xDB) != nil || !bytes.Equal(h.objects[piv.ObjectCertDigitalSig], cert) ||
				!bytes.Equal(h.objects[signatureStandaloneTag], key) {
				t.Fatalf("refused replacement = %+v, writes=%X, err=%v", result, h.writes, err)
			}
		})
	}

	for _, tc := range []struct {
		name   string
		change func(*replacementTestCard)
	}{
		{"newly observable public key", func(h *replacementTestCard) { h.publicPoint = yubiKeyTestPoint(t) }},
		{"different card serial", func(h *replacementTestCard) { h.serial = []byte{0, 0, 0, 20} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReplacementTestCard(t, slot, cert, key)
			h.publicPoint = nil
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			plan, err := a.PlanKeyDeletionWithOptions(s, slot, adapters.KeyDeletionOptions{AllowReplacement: true})
			if err != nil || plan.Strategy != adapters.KeyDeletionNative {
				t.Fatalf("plan = %+v, %v", plan, err)
			}
			tc.change(h)
			_, err = a.ApplyPlannedKeyDeletion(s, slot, plan)
			if !errors.Is(err, adapters.ErrKeyDeletionPlanChanged) {
				t.Fatalf("expected a stale plan error, got %v", err)
			}
			requireNoKeyMutation(t, h.Card)
		})
	}
}

func TestReplacementDeletionAcceptsCompleteChainedGenerationResponse(t *testing.T) {
	const slot = piv.SlotSignature
	h := newReplacementTestCard(t, slot, nil, nil)
	h.generateChained = true
	h.SetSuccessResponse(0xC0, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, h.replacementPoint)))
	a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
	plan := planReplacement(t, a, s, slot)
	enqueueManagementAuth(h.Card)
	result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
	if err != nil || result.Outcome != adapters.KeyDeletionLogical || findCommand(h.Card, 0xC0) == nil ||
		parseReplacementMarker(slot, h.objects[signatureStandaloneTag]).kind != replacementVerified {
		t.Fatalf("chained replacement result = %+v, err=%v", result, err)
	}
}

func TestReplacementDeletionOnlyHidesCurrentPlaceholder(t *testing.T) {
	const slot = piv.SlotSignature
	h := newReplacementTestCard(t, slot, nil, nil)
	a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
	plan := planReplacement(t, a, s, slot)
	enqueueManagementAuth(h.Card)
	if _, err := a.ApplyPlannedKeyDeletion(s, slot, plan); err != nil {
		t.Fatal(err)
	}
	h.TransmittedCommands = nil
	if _, err := a.AttestKey(s, slot); !errors.Is(err, piv.ErrPublicKeyNotFound) || findCommand(h.Card, 0xF9) != nil {
		t.Fatalf("replacement leaked through attestation: %v", err)
	}
	placeholder := fixedScalarP256Key()
	placeholder.D.SetInt64(2)
	placeholder.X, placeholder.Y = placeholder.Curve.ScalarBaseMult([]byte{2})
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &placeholder.PublicKey, placeholder)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.PutCertificate(s, slot, der); !errors.Is(err, adapters.ErrCertificateKeyUnavailable) {
		t.Fatalf("managed cert import accepted the placeholder: %v", err)
	}
	requireNoKeyMutation(t, h.Card)

	h.objects[piv.ObjectCertDigitalSig] = iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, der))
	got, err := a.ReadPublicKey(s, slot)
	if err != nil || !piv.PublicKeysEqual(&placeholder.PublicKey, got) {
		t.Fatalf("external certificate was hidden: %T, %v", got, err)
	}
	if plan := planReplacement(t, a, s, slot); !plan.Needed() {
		t.Fatalf("external certificate was ignored: %+v", plan)
	}

	h.objects[piv.ObjectCertDigitalSig] = nil
	h.publicPoint = yubiKeyTestPoint(t)
	got, err = a.ReadPublicKey(s, slot)
	if err != nil || !piv.PublicKeysEqual(&fixedScalarP256Key().PublicKey, got) {
		t.Fatalf("new externally provisioned key was hidden: %T, %v", got, err)
	}
	if plan := planReplacement(t, a, s, slot); !plan.Needed() {
		t.Fatalf("stale marker hid an externally provisioned key: %+v", plan)
	}
}

func TestReplacementDeletionCanRepeatWhenMetadataUnsupported(t *testing.T) {
	for _, tc := range []struct {
		name    string
		slot    piv.Slot
		version []byte
	}{
		{"NEO", piv.SlotCardAuth, []byte{1, 0, 4}},
		{"YubiKey 4", 0x95, []byte{4, 2, 8}},
		{"YubiKey 5 before metadata", piv.SlotKeyManagement, []byte{5, 2, 7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var standard, standalone []byte
			if tc.slot == 0x95 {
				template, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
				if err != nil {
					t.Fatal(err)
				}
				standalone = template
			} else {
				standard = iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
			}
			h := newReplacementTestCard(t, tc.slot, standard, standalone)
			h.version, h.metadataStatus = tc.version, iso7816.SwInsNotSupported
			h.SetSuccessResponse(0x03, []byte{3, 4, 9, 0, 0, 0})
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			plan := planReplacement(t, a, s, tc.slot)
			if !plan.Needed() || plan.Replacement.IdentityObservable || plan.PrivateKeyState != adapters.SlotStateUnknown {
				t.Fatalf("unobservable plan misstates key identity: %+v", plan)
			}
			enqueueManagementAuth(h.Card)
			result, err := a.ApplyPlannedKeyDeletion(s, tc.slot, plan)
			if err != nil || !result.Changed() || result.Outcome != adapters.KeyDeletionReplaced ||
				result.PrivateKeyState != adapters.SlotStatePresent || h.generations != 1 {
				t.Fatalf("replacement = %+v, %v", result, err)
			}
			h.TransmittedCommands = nil
			s = newYubiKeyPolicySession(h.Card)
			description, err := a.DescribeSlot(s, tc.slot)
			if err != nil || description.KeyState != adapters.SlotStateUnknown || description.PublicKey != nil || description.ReplacementKeyPresent {
				t.Fatalf("marker alone cannot establish identity, description = %+v, %v", description, err)
			}
			standaloneTag, _ := PublicKeyObjectID(tc.slot)
			if parseReplacementMarker(tc.slot, h.objects[standaloneTag]).kind != 0 {
				t.Fatal("replacement on an applet without metadata wrote a marker")
			}
			h.writes = nil
			plan = planReplacement(t, a, s, tc.slot)
			enqueueManagementAuth(h.Card)
			result, err = a.ApplyPlannedKeyDeletion(s, tc.slot, plan)
			if err != nil || result.Outcome != adapters.KeyDeletionReplaced || h.generations != 2 || len(h.writes) != 0 {
				t.Fatalf("repeat = %+v, writes=%X, generations=%d, err=%v", result, h.writes, h.generations, err)
			}
			h.TransmittedCommands = nil
			tag, _ := piv.ObjectIDForSlot(tc.slot)
			h.objects[tag] = iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
			if key, err := a.ReadPublicKey(s, tc.slot); key == nil || err != nil {
				t.Fatalf("unobservable marker concealed a new external certificate: %T, %v", key, err)
			}
			requireNoKeyMutation(t, h.Card)
		})
	}
}

func TestReplacementDeletionAllowsMissingPublicEvidence(t *testing.T) {
	const slot = piv.SlotCardAuth
	for _, tc := range []struct {
		name   string
		object []byte
	}{
		{"missing objects", nil},
		{"empty objects", iso7816.EncodeTLV(0x53, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReplacementTestCard(t, slot, tc.object, tc.object)
			h.version, h.metadataStatus = []byte{4, 2, 8}, iso7816.SwInsNotSupported
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			plan := planReplacement(t, a, s, slot)
			requireNoKeyMutation(t, h.Card)
			enqueueManagementAuth(h.Card)
			result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
			if err != nil || result.Outcome != adapters.KeyDeletionReplaced || h.generations != 1 || len(h.writes) != 0 {
				t.Fatalf("replacement without public evidence = %+v, %v", result, err)
			}
		})
	}
	t.Run("evidence removed after planning", func(t *testing.T) {
		template, err := piv.EncodePublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		h := newReplacementTestCard(t, slot, nil, template)
		h.version, h.metadataStatus = []byte{4, 2, 8}, iso7816.SwInsNotSupported
		a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
		plan := planReplacement(t, a, s, slot)
		delete(h.objects, 0x5FFF00|uint(slot))
		h.TransmittedCommands = nil
		result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
		if !errors.Is(err, adapters.ErrKeyDeletionPlanChanged) || result.Changed() {
			t.Fatalf("apply after losing public evidence = %+v, %v", result, err)
		}
		requireNoKeyMutation(t, h.Card)
	})
}

func TestReplacementMarkerSurvivesFailedReprovisionAndClearsAfterSuccess(t *testing.T) {
	const slot = piv.SlotSignature
	for _, operation := range []string{"generate", "import"} {
		t.Run(operation, func(t *testing.T) {
			h := newReplacementTestCard(t, slot, nil, nil)
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			plan := planReplacement(t, a, s, slot)
			enqueueManagementAuth(h.Card)
			if _, err := a.ApplyPlannedKeyDeletion(s, slot, plan); err != nil {
				t.Fatal(err)
			}
			before := h.objects[signatureStandaloneTag]
			key := fixedScalarP256Key()
			h.RegisterINSHandler(InsImportKey, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				if h.generateError != nil {
					return nil, h.generateError
				}
				h.publicPoint = yubiKeyTestPoint(t)
				return emulator.BuildSuccessResponse(nil), nil
			})
			h.replacementPoint = yubiKeyTestPoint(t)
			replace := func() error {
				enqueueManagementAuth(h.Card)
				if operation == "import" {
					return a.ImportKey(s, slot, piv.AlgECCP256, key, 0, 0)
				}
				_, err := a.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
				return err
			}
			h.generateError = errors.New("lost private command response")
			h.afterGenerate = func() {
				x, y := key.Curve.ScalarBaseMult([]byte{2})
				h.publicPoint = internalutil.MustEncodeUncompressedPoint(key.Curve, x, y)
			}
			if err := replace(); err == nil {
				t.Fatal("expected failed reprovision")
			}
			if !bytes.Equal(h.objects[signatureStandaloneTag], before) {
				t.Fatal("failed reprovision removed replacement identity")
			}
			if _, err := a.ReadPublicKey(s, slot); !errors.Is(err, piv.ErrPublicKeyNotFound) {
				t.Fatalf("failed reprovision exposed placeholder: %v", err)
			}
			h.generateError, h.afterGenerate = nil, nil
			if err := replace(); err != nil {
				t.Fatal(err)
			}
			if parseReplacementMarker(slot, h.objects[signatureStandaloneTag]).kind != 0 {
				t.Fatal("successful reprovision retained replacement marker")
			}
			got, err := a.ReadPublicKey(s, slot)
			if err != nil || !piv.PublicKeysEqual(got, &key.PublicKey) {
				t.Fatalf("reprovisioned key = %T, %v", got, err)
			}
		})
	}
}

func TestReplacementDeletionRecoversLegacyMarkers(t *testing.T) {
	const slot = piv.SlotSignature
	for _, kind := range []byte{replacementPending, replacementAcknowledged} {
		marker := (replacementMarker{kind: kind}).encode(slot)
		cert := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
		h := newReplacementTestCard(t, slot, cert, marker)
		h.metadataStatus = iso7816.SwInsNotSupported
		a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
		if err := a.DeleteCertificate(s, slot); !errors.Is(err, ErrKeyReplacementRequiresInspection) {
			t.Fatalf("certificate deletion could overwrite a legacy marker: %v", err)
		}
		plan := planReplacement(t, a, s, slot)
		requireNoKeyMutation(t, h.Card)
		enqueueManagementAuth(h.Card)
		result, err := a.ApplyPlannedKeyDeletion(s, slot, plan)
		if err != nil || result.Outcome != adapters.KeyDeletionReplaced || h.generations != 1 ||
			!slices.Equal(h.writes, []uint{piv.ObjectCertDigitalSig, signatureStandaloneTag}) ||
			parseReplacementMarker(slot, h.objects[signatureStandaloneTag]).kind != 0 {
			t.Fatalf("recovery of marker %d = %+v, writes=%X, err=%v", kind, result, h.writes, err)
		}
	}
}

func TestReplacementMarkerReprovisionVerifiesFinalWrite(t *testing.T) {
	const slot = piv.SlotSignature
	for _, tc := range []struct {
		name           string
		version        []byte
		metadataStatus uint16
	}{
		{"native metadata", []byte{5, 4, 3}, iso7816.SwSuccess},
		{"standalone public key", []byte{4, 2, 8}, iso7816.SwInsNotSupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
			h := newReplacementTestCard(t, slot, cert, nil)
			h.version, h.metadataStatus = tc.version, tc.metadataStatus
			a, s := NewAdapter(), newYubiKeyPolicySession(h.Card)
			if tc.metadataStatus == iso7816.SwInsNotSupported {
				h.objects[signatureStandaloneTag] = (replacementMarker{kind: replacementAcknowledged}).encode(slot)
			} else {
				plan := planReplacement(t, a, s, slot)
				enqueueManagementAuth(h.Card)
				if _, err := a.ApplyPlannedKeyDeletion(s, slot, plan); err != nil {
					t.Fatal(err)
				}
			}
			marker := h.objects[signatureStandaloneTag]
			h.ignoreWrite[signatureStandaloneTag] = true
			h.replacementPoint = yubiKeyTestPoint(t)
			enqueueManagementAuth(h.Card)
			_, err := a.GenerateKey(s, slot, piv.AlgECCP256, 0, 0)
			var partial *adapters.SlotMutationError
			if !errors.As(err, &partial) || partial.Stage != "persist public key" || !partial.PrivateKeyMayHaveChanged {
				t.Fatalf("acknowledged but ignored marker write = %v", err)
			}
			if !bytes.Equal(h.objects[signatureStandaloneTag], marker) {
				t.Fatal("fixture did not retain the previous replacement marker")
			}
		})
	}
}
