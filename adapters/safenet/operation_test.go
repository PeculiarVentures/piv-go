package safenet

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type mutationFaultCard struct {
	*emulator.Card
	beginErr, endErr error
	intercept        func([]byte) ([]byte, error, bool)
	direct           func() bool
	begins, ends     int
}

func (c *mutationFaultCard) Begin() error {
	c.begins++
	if c.beginErr != nil {
		return c.beginErr
	}
	return c.Card.Begin()
}

func (c *mutationFaultCard) End() error {
	c.ends++
	_ = c.Card.End()
	return c.endErr
}

func (c *mutationFaultCard) DirectAPDUResponses(transport any) bool {
	return c == transport && (c.direct == nil || c.direct())
}

func (c *mutationFaultCard) Transmit(raw []byte) ([]byte, error) {
	if c.intercept != nil {
		if response, err, handled := c.intercept(raw); handled {
			return response, err
		}
	}
	return c.Card.Transmit(raw)
}

func requireSafeNetOutcome(t *testing.T, err error, id, stage string, outcome piv.Outcome) *piv.OperationError {
	t.Helper()
	result, ok := err.(*piv.OperationError)
	if !ok || result.Operation != id || result.Stage != stage || result.Outcome != outcome {
		t.Fatalf("operation error = %#v (%v), want %s at %s with outcome %v", err, err, id, stage, outcome)
	}
	return result
}

func TestSafeNetRotationReservesAndPublishesVerifiedKeyDespiteEndError(t *testing.T) {
	endFailure := errors.New("end rotation")
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	card.SetSuccessResponse(0xCB, nil)
	card.SetSuccessResponse(0xDB, nil)
	enqueueManagementAuthenticate(card)
	enqueueManagementAuthenticate(card)
	transport := &mutationFaultCard{Card: card, endErr: endFailure}
	transport.intercept = func(raw []byte) ([]byte, error, bool) {
		if !card.InTransaction {
			t.Fatalf("APDU %X sent outside rotation transaction", raw[:4])
		}
		return nil, nil, false
	}
	newKey := bytes.Repeat([]byte{0x22}, 16)
	session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(0, defaultManagementKey))
	err := NewAdapter().ChangeManagementKey(session, piv.AlgAES128, newKey)
	requireSafeNetOutcome(t, err, "change-management-key", "end", piv.Applied)
	var end *piv.TransactionEndError
	var rotation *adapters.ManagementKeyMutationError
	if !errors.Is(err, endFailure) || !errors.As(err, &end) || !end.CallbackSucceeded || !errors.As(err, &rotation) || !rotation.Verified {
		t.Fatalf("verified rotation lost cleanup evidence: %v", err)
	}
	if session.ManagementAlgorithm != piv.AlgAES128 || !bytes.Equal(session.ManagementKey, newKey) {
		t.Fatal("verified key was not published to the caller")
	}
	if transport.begins != 1 || transport.ends != 1 {
		t.Fatalf("rotation used %d Begin and %d End calls", transport.begins, transport.ends)
	}
	var headers [][4]byte
	for _, command := range card.TransmittedCommands {
		headers = append(headers, [4]byte(command))
	}
	want := [][4]byte{{1, 0xA4, 4, 0}, {0x81, 0xCB, 0xDF, 0x30}, {0x81, 0xCB, 0x3F, 0xFF}, {0x81, 0xCB, 0x3F, 0xFF},
		{0, 0x87, piv.AlgAES128, 0x9B}, {0, 0x87, piv.AlgAES128, 0x9B}, {0, 0xDB, 0x3F, 0xFF},
		{0, 0x87, piv.AlgAES128, 0x9B}, {0, 0x87, piv.AlgAES128, 0x9B}}
	if !slices.Equal(headers, want) {
		t.Fatalf("rotation headers = %X, want %X", headers, want)
	}
}

func TestSafeNetGenerateInterruptionIncludesPreparationAndReadback(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	endFailure := errors.New("end generation")
	blocked := errors.Join(errors.New("frame rejected before transport"), iso7816.ErrNotTransmitted)
	readFailure := errors.New("readback failed")
	for _, tc := range []struct {
		name                 string
		firstWrite, generate bool
		readback             bool
		opaqueClear          uint
		stage                string
		outcome              piv.Outcome
		cause                error
	}{
		{name: "before first ECC parameter", firstWrite: true, stage: "load ECC parameters", outcome: piv.NotSent, cause: blocked},
		{name: "before generate after preparation", generate: true, stage: "generate command", outcome: piv.Unknown, cause: blocked},
		{name: "failed generation readback", readback: true, stage: "verify generation metadata", outcome: piv.Unknown, cause: readFailure},
		{name: "failed cleanup after verification", stage: "end", outcome: piv.Applied, cause: endFailure},
		{name: "certificate clear unconfirmed", opaqueClear: standard, stage: "end", outcome: piv.Unknown, cause: endFailure},
		{name: "mirror clear superseded", opaqueClear: mirror, stage: "end", outcome: piv.Applied, cause: endFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := NewGenerateKeyEmulatorCard(slot)
			direct, opaqueClearSeen := true, false
			transport := &mutationFaultCard{Card: card, direct: func() bool { return direct }}
			if tc.cause == endFailure {
				transport.endErr = endFailure
			}
			generated := false
			transport.intercept = func(raw []byte) ([]byte, error, bool) {
				direct = true
				if tc.opaqueClear != 0 && raw[1] == 0xDB {
					tag, value, err := decodeSafeNetPutDataCommand(raw)
					if err != nil {
						return nil, err, true
					}
					if tag == tc.opaqueClear && bytes.Equal(value, iso7816.EncodeTLV(0x53, nil)) {
						direct, opaqueClearSeen = false, true
					}
				}
				switch {
				case tc.firstWrite && raw[1] == 0xDB, tc.generate && raw[1] == 0x47:
					return nil, blocked, true
				case raw[1] == 0x47:
					generated = true
				case tc.readback && generated && raw[0] == 0x81 && raw[1] == 0xCB:
					return nil, readFailure, true
				}
				return nil, nil, false
			}
			session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			key, err := NewAdapter().GenerateKey(session, slot, piv.AlgECCP256, 0, 0)
			requireSafeNetOutcome(t, err, piv.OperationGenerateKey, tc.stage, tc.outcome)
			if tc.opaqueClear != 0 && !opaqueClearSeen {
				t.Fatalf("did not exercise unconfirmed clear of %06X", tc.opaqueClear)
			}
			if !errors.Is(err, tc.cause) || (key != nil) != (tc.readback || tc.cause == endFailure) {
				t.Fatalf("generation lost its result or error: key=%T, err=%v", key, err)
			}
		})
	}
}

func TestSafeNetCertificateEvidenceTracksOnlyFinalTargetFrame(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	publicObject, err := encodePublicObject(piv.AlgECCP256, certificate.PublicKey.(*ecdsa.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	unsent := errors.Join(errors.New("write frame blocked"), iso7816.ErrNotTransmitted)
	lost := errors.New("response lost after write")
	for _, tc := range []struct {
		name          string
		interrupt     int
		cause         error
		forward       bool
		wantEvidence  bool
		wantInstalled bool
	}{
		{name: "mirror blocked", interrupt: 1, cause: unsent},
		{name: "target first frame blocked", interrupt: 2, cause: unsent},
		{name: "target final frame blocked after intermediate ACK", interrupt: 3, cause: unsent},
		{name: "target final response lost", interrupt: 3, cause: lost, forward: true, wantEvidence: true, wantInstalled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := map[uint][]byte{standard: publicObject}
			var fail uint
			card, _, writes := safeNetCertificateMutationCard(t, state, &fail)
			transport := &mutationFaultCard{Card: card}
			frames := 0
			transport.intercept = func(raw []byte) ([]byte, error, bool) {
				if raw[1] != 0xDB {
					return nil, nil, false
				}
				frames++
				if frames != tc.interrupt {
					return nil, nil, false
				}
				if tc.forward {
					if _, err := card.Transmit(raw); err != nil {
						t.Fatal(err)
					}
				}
				return nil, tc.cause, true
			}
			session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			stage, outcome := adapters.StageWriteCertificate, piv.Unknown
			if tc.interrupt == 1 {
				stage, outcome = "preserve mirror public key", piv.NotSent
			}
			result := requireSafeNetOutcome(t, NewAdapter().PutCertificate(session, slot, der), piv.OperationPutCertificate, stage, outcome)
			if !errors.Is(result, tc.cause) {
				t.Fatalf("missing original cause: %v", result)
			}
			var expected []piv.CertificateWriteEvidence
			if tc.wantEvidence {
				expected = []piv.CertificateWriteEvidence{{Slot: slot, Object: standard}}
			}
			if !slices.Equal(result.CertificateWrites, expected) {
				t.Fatalf("target evidence = %+v, want %+v", result.CertificateWrites, expected)
			}
			if bytes.Equal(state[standard], buildCertificateObject(der)) != tc.wantInstalled {
				t.Fatal("certificate state does not match the injected failure")
			}
			if tc.interrupt > 1 && (!bytes.Equal(state[mirror], publicObject) || (*writes)[0] != mirror) {
				t.Fatal("mirror preparation did not take effect before target frame")
			}
		})
	}
}

func TestSafeNetCertificateNoOpAndAppliedAfterEnd(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	publicObject, err := encodePublicObject(piv.AlgECCP256, certificate.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	endFailure := errors.New("end certificate operation")
	for _, tc := range []struct {
		name             string
		alreadyInstalled bool
		outcome          piv.Outcome
	}{
		{"no-op", true, piv.NotSent},
		{"installed", false, piv.Applied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := map[uint][]byte{mirror: publicObject}
			if tc.alreadyInstalled {
				state[standard] = buildCertificateObject(der)
			}
			var fail uint
			card, _, writes := safeNetCertificateMutationCard(t, state, &fail)
			transport := &mutationFaultCard{Card: card, endErr: endFailure}
			session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			changed, err := NewAdapter().ApplyCertificateChange(session, slot, der)
			result := requireSafeNetOutcome(t, err, piv.OperationPutCertificate, "end", tc.outcome)
			var end *piv.TransactionEndError
			if !errors.Is(err, endFailure) || !errors.As(err, &end) || !end.CallbackSucceeded || changed == tc.alreadyInstalled {
				t.Fatalf("apply certificate change = %t, %v", changed, err)
			}
			if tc.alreadyInstalled {
				if len(result.CertificateWrites) != 0 || len(*writes) != 0 {
					t.Fatal("no-op reported certificate writes")
				}
			} else if !slices.Equal(result.CertificateWrites, []piv.CertificateWriteEvidence{{Slot: slot, Object: standard}}) ||
				!bytes.Equal(state[standard], buildCertificateObject(der)) {
				t.Fatal("missing installation evidence after completion")
			}
		})
	}
}

func TestSafeNetResetOutcomeAndVerifiedSession(t *testing.T) {
	const additionalMirror uint = 0xFFF30D
	advertisedMirrors := []uint{0xFFF305, additionalMirror}
	wrongData := emulator.BuildResponse(nil, iso7816.SwWrongData)
	beginFailure := errors.New("begin reset")
	endFailure := errors.New("end reset")
	for _, tc := range []struct {
		name        string
		beginErr    error
		endErr      error
		pukStatus   uint16
		readerName  string
		mirrorTags  []uint
		clearTag    uint
		clearStatus uint16
		aliasProbe  []byte
		clearProbe  []byte
		continuedSW uint16
		stage       string
		outcome     piv.Outcome
		verified    bool
	}{
		{name: "begin failed", beginErr: beginFailure, stage: "begin", outcome: piv.NotSent},
		{name: "PUK refused after PIN and object changes", pukStatus: 0x63C1, stage: "restore default PUK", outcome: piv.Unknown},
		{name: "both PUK and End failed", pukStatus: 0x63C1, endErr: endFailure, stage: "restore default PUK", outcome: piv.Unknown},
		{name: "wrong data stops reset even when End succeeds", clearStatus: 0x6A80, stage: "verify cleared object", outcome: piv.Unknown},
		{name: "wrong data and End failure both survive", endErr: endFailure, clearStatus: 0x6A80, stage: "verify cleared object", outcome: piv.Unknown},
		{name: "missing write target but live object on read", clearStatus: 0x6A82, clearProbe: emulator.BuildSuccessResponse([]byte{0x53, 1, 0x42}), stage: "verify cleared object", outcome: piv.Unknown},
		{name: "continued missing status does not prove absence", clearStatus: 0x6A82, clearProbe: emulator.BuildResponse(nil, 0x6101), continuedSW: 0x6A88, stage: "verify cleared object", outcome: piv.Unknown},
		{name: "live CHUID alias prevents reset success", clearStatus: 0x6A82, clearProbe: emulator.BuildResponse(nil, 0x6A82), aliasProbe: emulator.BuildSuccessResponse([]byte{0x53, 1, 0x42}), stage: "verify cleared object", outcome: piv.Unknown},
		{name: "direct wrong data for both CHUID views", clearStatus: 0x6A80, clearProbe: emulator.BuildResponse(nil, 0x6A80), aliasProbe: emulator.BuildResponse(nil, 0x6A80), endErr: endFailure, stage: "end", outcome: piv.Applied, verified: true},
		{name: "direct read verifies slot absence", clearStatus: 0x6A82, clearProbe: emulator.BuildResponse(nil, 0x6A88), endErr: endFailure, stage: "end", outcome: piv.Applied, verified: true},
		{name: "readback verifies empty slot value after wrong data", clearStatus: 0x6A80, clearProbe: emulator.BuildSuccessResponse([]byte{0x53, 0}), endErr: endFailure, stage: "end", outcome: piv.Applied, verified: true},
		{name: "Fusion CCC absent", clearTag: piv.ObjectCCC, clearStatus: 0x6A80, clearProbe: wrongData, endErr: endFailure, stage: "end", outcome: piv.Applied, verified: true},
		{name: "Fusion additional advertised mirror absent", mirrorTags: advertisedMirrors, clearTag: additionalMirror, clearStatus: 0x6A80, clearProbe: wrongData, endErr: endFailure, stage: "end", outcome: piv.Applied, verified: true},
		{name: "Fusion Card Authentication mirror absent", clearTag: safeNetCardAuthMirrorTag, clearStatus: 0x6A80, clearProbe: wrongData, endErr: endFailure, stage: "end", outcome: piv.Applied, verified: true},
		{name: "other SafeNet CCC still unverified", readerName: "SafeNet eToken 5110", clearTag: piv.ObjectCCC, clearStatus: 0x6A80, clearProbe: wrongData, stage: "verify cleared object", outcome: piv.Unknown},
		{name: "other SafeNet additional mirror still unverified", readerName: "SafeNet eToken 5110", mirrorTags: advertisedMirrors, clearTag: additionalMirror, clearStatus: 0x6A80, clearProbe: wrongData, stage: "verify cleared object", outcome: piv.Unknown},
		{name: "Fusion mirror continuation does not prove absence", mirrorTags: advertisedMirrors, clearTag: additionalMirror, clearStatus: 0x6A80, clearProbe: emulator.BuildResponse(nil, 0x6101), continuedSW: 0x6A80, stage: "verify cleared object", outcome: piv.Unknown},
		{name: "Fusion generation object still requires successful clear", clearTag: 0xFF900A, clearStatus: 0x6A80, stage: "clear private key", outcome: piv.Unknown},
		{name: "completed before End failed", endErr: endFailure, stage: "end", outcome: piv.Applied, verified: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mirrors := tc.mirrorTags
			if mirrors == nil {
				mirrors = []uint{0xFFF305, 0xFFF30A}
			}
			card, session := newResetTokenTestSessionWithMirrors(mirrors...)
			if tc.readerName != "" {
				session.ReaderName = tc.readerName
			}
			clearTag := tc.clearTag
			if clearTag == 0 {
				clearTag = piv.ObjectCHUID
			}
			oldKey := append([]byte(nil), session.ManagementKey...)
			transport := &mutationFaultCard{Card: card, beginErr: tc.beginErr, endErr: tc.endErr}
			session.Client = piv.NewClient(transport)
			if tc.pukStatus != 0 {
				card.SetResponse(0x24, nil, tc.pukStatus)
			}
			clearRejected, probed := false, false
			if tc.clearStatus != 0 {
				card.RegisterHandler(func(raw []byte) bool {
					if !isPutDataCommand(raw) {
						return false
					}
					tag, _, err := decodeSafeNetPutDataCommand(raw)
					return err == nil && tag == clearTag
				}, func(_ *emulator.Card, _ []byte) ([]byte, error) {
					clearRejected = true
					return emulator.BuildResponse(nil, tc.clearStatus), nil
				})
			}
			if tc.clearProbe != nil {
				card.RegisterHandler(isGetDataCommand, func(_ *emulator.Card, raw []byte) ([]byte, error) {
					if tc.aliasProbe != nil && isReadObject(raw, safeNetCHUIDAlias) {
						return tc.aliasProbe, nil
					}
					if isReadObject(raw, clearTag) {
						probed = true
					}
					return tc.clearProbe, nil
				})
			}
			if tc.continuedSW != 0 {
				card.SetResponse(0xC0, nil, tc.continuedSW)
			}
			err := NewAdapter().ResetToken(session, adapters.ResetTokenParams{PUK: defaultPUK})
			requireSafeNetOutcome(t, err, piv.OperationReset, tc.stage, tc.outcome)
			if clearRejected != (tc.clearStatus != 0) || probed != (tc.clearProbe != nil) {
				t.Fatalf("clear rejected=%t readback=%t for object %06X", clearRejected, probed, clearTag)
			}
			if tc.clearStatus != 0 && !tc.verified {
				if !errors.Is(err, iso7816.StatusError(tc.clearStatus)) || hasCommandPrefix(card.TransmittedCommands, []byte{0x00, 0x2C}) {
					t.Fatalf("unverified clear = %v, continued with credential restoration", err)
				}
			}
			if tc.continuedSW != 0 && !errors.Is(err, iso7816.StatusError(tc.continuedSW)) {
				t.Fatalf("missing readback failure: %v", err)
			}
			wantKey := oldKey
			if tc.verified {
				wantKey = defaultManagementKey
			}
			if !bytes.Equal(session.ManagementKey, wantKey) || transport.begins != 1 {
				t.Fatal("reset changed the session before confirming the new key or skipped reservation")
			}
			if tc.beginErr != nil {
				if !errors.Is(err, tc.beginErr) || transport.ends != 0 || len(card.TransmittedCommands) != 0 {
					t.Fatalf("denied Begin reached the card: %v", err)
				}
				return
			}
			if transport.ends != 1 || !bytes.HasPrefix(card.TransmittedCommands[0], []byte{0, 0x87}) {
				t.Fatal("reset did not preserve initial authenticated applet selection")
			}
			if tc.pukStatus != 0 {
				var rejection *piv.CredentialRejectedError
				if !errors.Is(err, iso7816.StatusError(tc.pukStatus)) || !errors.As(err, &rejection) || rejection.Kind != piv.CredentialPUK || rejection.RetriesLeft != 1 {
					t.Fatalf("missing the PUK rejection: %v", err)
				}
			}
			if tc.endErr != nil && !errors.Is(err, tc.endErr) {
				t.Fatalf("missing End failure: %v", err)
			}
		})
	}
}

func TestSafeNetApplyPlannedDeletionKeepsResultOnFailedEnd(t *testing.T) {
	const slot = piv.SlotAuthentication
	endFailure := errors.New("end key deletion")
	card := NewDeleteKeyEmulatorCard()
	transport := &mutationFaultCard{Card: card, endErr: endFailure}
	session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	plan := adapters.KeyDeletionPlan{Slot: slot, Strategy: adapters.KeyDeletionVendorReset}
	result, err := NewAdapter().ApplyPlannedKeyDeletion(session, slot, plan)
	requireSafeNetOutcome(t, err, "delete-key", "end", piv.Applied)
	var end *piv.TransactionEndError
	if !errors.Is(err, endFailure) || !errors.As(err, &end) || !end.CallbackSucceeded || result.Outcome != adapters.KeyDeletionPhysical {
		t.Fatalf("planned deletion result = %+v, %v", result, err)
	}
}

func TestSafeNetResetAuthenticationCanSpendAttemptBeforeWrite(t *testing.T) {
	card, session := newResetTokenTestSession()
	remaining := 3
	authFrames := 0
	transport := &mutationFaultCard{Card: card}
	transport.intercept = func(raw []byte) ([]byte, error, bool) {
		if len(raw) >= 4 && raw[1] == 0x87 && raw[3] == 0x9B {
			authFrames++
			if authFrames == 2 {
				remaining--
				return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil, true
			}
		}
		return nil, nil, false
	}
	session.Client = piv.NewClient(transport)
	err := NewAdapter().ResetToken(session, adapters.ResetTokenParams{PUK: defaultPUK})
	requireSafeNetOutcome(t, err, piv.OperationReset, "authentication", piv.NotSent)
	if !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) || remaining != 2 {
		t.Fatalf("reset authentication = %v, remaining attempts = %d", err, remaining)
	}
	for _, raw := range card.TransmittedCommands {
		if isPutDataCommand(raw) {
			t.Fatalf("unexpected write after refused authentication: %X", raw[:4])
		}
	}
}
