package yubikey

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type outcomeTestCard struct {
	*emulator.Card
	transmitBefore func([]byte) error
	endErr         error
}

func (c *outcomeTestCard) Transmit(command []byte) ([]byte, error) {
	if c.transmitBefore != nil {
		if err := c.transmitBefore(command); err != nil {
			return nil, err
		}
	}
	return c.Card.Transmit(command)
}

func (c *outcomeTestCard) End() error {
	_ = c.Card.End()
	return c.endErr
}

func requireYubiKeyOutcome(t *testing.T, err error, operationID, stage string, want piv.Outcome) *piv.OperationError {
	t.Helper()
	outcome, ok := err.(*piv.OperationError)
	if !ok || outcome.Operation != operationID || outcome.Outcome != want || stage != "" && outcome.Stage != stage ||
		outcome.Error() != outcome.Err.Error() {
		t.Fatalf("want outer %s stage=%q outcome=%d, got %#v: %v", operationID, stage, want, err, err)
	}
	return outcome
}

func TestYubiKeyResetOperationOutcome(t *testing.T) {
	endFailure := errors.New("test End failed")
	for _, tc := range []struct {
		name    string
		sw      uint16
		end     error
		outcome piv.Outcome
		stage   string
	}{
		{name: "blocking PIN succeeded, blocking PUK failed", sw: iso7816.SwWrongData, outcome: piv.Unknown, stage: "block PUK"},
		{name: "reset succeeded before End failed", sw: iso7816.SwAuthBlocked, end: endFailure, outcome: piv.Applied, stage: "end"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := emulator.NewCard()
			mock.RegisterINSHandler(0xF7, func(_ *emulator.Card, cmd []byte) ([]byte, error) {
				if cmd[3] == 0x96 {
					return emulator.BuildResponse(nil, iso7816.SwReferencedDataNotFound), nil
				}
				return emulator.BuildSuccessResponse(encodePINMetadataTLV(3, 1, false)), nil
			})
			mock.SetResponse(0x20, nil, iso7816.SwAuthBlocked)
			mock.SetResponse(0x2C, nil, tc.sw)
			mock.SetSuccessResponse(0xFB, nil)
			card := &outcomeTestCard{Card: mock, endErr: tc.end, transmitBefore: func(command []byte) error {
				if !mock.InTransaction || command[1] == 0xA4 {
					t.Fatalf("reset must retain the current applet throughout one transaction: %X", command[:4])
				}
				return nil
			}}
			session := newYubiKeyPolicySession(mock)
			session.Client = piv.NewClient(card)
			oldKey := bytes.Repeat([]byte{0x22}, 24)
			session.ManagementKey = oldKey
			err := admin.ResetToken(adapters.NewRuntime(session, NewAdapter()), adapters.ResetTokenParams{})
			requireYubiKeyOutcome(t, err, piv.OperationReset, tc.stage, tc.outcome)
			if tc.end != nil {
				var end *piv.TransactionEndError
				if !errors.Is(err, tc.end) || !errors.As(err, &end) || !end.CallbackSucceeded ||
					!bytes.Equal(session.ManagementKey, defaultManagementKey) || session.ManagementAlgorithm != 0 {
					t.Fatalf("completed reset did not retain End and publish defaults: %v", err)
				}
			} else if !errors.Is(err, iso7816.StatusError(tc.sw)) || findCommand(mock, 0xFB) != nil ||
				!bytes.Equal(session.ManagementKey, oldKey) {
				t.Fatalf("partial reset lost cause or changed credentials: %v", err)
			}
		})
	}
}

func TestYubiKeyRotationPublishesVerifiedKeyWhenEndFails(t *testing.T) {
	mock := emulator.NewCard()
	enqueueManagementAuth(mock)
	enqueueManagementAuth(mock)
	mock.SetSuccessResponse(0xFF, nil)
	endFailure := errors.New("test End failed")
	card := &outcomeTestCard{Card: mock, endErr: endFailure, transmitBefore: func(command []byte) error {
		if !mock.InTransaction || command[1] == 0xA4 {
			t.Fatalf("rotation must retain the current applet throughout one transaction: %X", command[:4])
		}
		return nil
	}}
	session := newYubiKeyPolicySession(mock)
	session.Client = piv.NewClient(card)
	newKey := bytes.Repeat([]byte{0x22}, 24)
	err := admin.ChangeManagementKey(adapters.NewRuntime(session, NewAdapter()), piv.Alg3DES, newKey)
	requireYubiKeyOutcome(t, err, operationChangeManagementKey, "end", piv.Applied)
	var end *piv.TransactionEndError
	var mutation *adapters.ManagementKeyMutationError
	if !errors.Is(err, endFailure) || !errors.As(err, &end) || !end.CallbackSucceeded ||
		!errors.As(err, &mutation) || !mutation.Verified || !bytes.Equal(session.ManagementKey, newKey) {
		t.Fatalf("rotation lost verified result or legacy errors: %v", err)
	}
}

func TestYubiKeyGenerateTracksPreparationAndEnd(t *testing.T) {
	endFailure := errors.New("test End failed")
	for _, tc := range []struct {
		name     string
		sw       uint16
		response []byte
		end      error
		want     piv.Outcome
		stage    string
	}{
		{name: "generate refused after clearing public objects", sw: iso7816.SwWrongData, want: piv.Unknown, stage: "generate command"},
		{name: "generated public key malformed", sw: iso7816.SwSuccess, response: []byte{0x7F}, want: piv.Unknown, stage: "generate command"},
		{name: "completed with public copy before End failed", sw: iso7816.SwSuccess, end: endFailure, want: piv.Applied, stage: "end"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := emulator.NewCard()
			mock.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			mock.SetSuccessResponse(0xDB, nil)
			enqueueManagementAuth(mock)
			if tc.end != nil {
				tc.response = iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t)))
			}
			mock.SetResponse(0x47, tc.response, tc.sw)
			session := newYubiKeyPolicySession(mock)
			session.Client = piv.NewClient(&outcomeTestCard{Card: mock, endErr: tc.end})
			publicKey, err := NewAdapter().GenerateKey(session, piv.SlotSignature, piv.AlgECCP256, 0, 0)
			requireYubiKeyOutcome(t, err, piv.OperationGenerateKey, tc.stage, tc.want)
			if tc.end != nil {
				if publicKey == nil || !errors.Is(err, tc.end) {
					t.Fatalf("confirmed result or End lost: %T, %v", publicKey, err)
				}
			} else {
				var legacy *adapters.SlotMutationError
				if !errors.As(err, &legacy) || legacy.Stage != tc.stage || legacy.Slot != piv.SlotSignature ||
					findCommand(mock, 0xDB) == nil {
					t.Fatalf("mutation lost its slot or preparatory effects: %v", err)
				}
			}
		})
	}
}

func TestYubiKeyCertificateOutcomeExcludesUnsentTarget(t *testing.T) {
	der := mustCreateYubiKeyTestCertificate(t)
	stale, err := piv.EncodeRecoveredPublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, standalone := range [][]byte{nil, stale} {
		storage := newCertificateStorage(t, nil, standalone)
		stubCertificateTestMetadata(t, storage.Card, der)
		enqueueManagementAuth(storage.Card)
		card := &outcomeTestCard{Card: storage.Card, transmitBefore: func(command []byte) error {
			// Leave an optional standalone clear in place. Reject an APDU in
			// the intended certificate's logical PUT DATA before transmission.
			if command[1] == 0xDB && (standalone == nil || len(storage.writes) == 1) {
				return iso7816.ErrNotTransmitted
			}
			return nil
		}}
		session := newYubiKeyPolicySession(storage.Card)
		session.Client = piv.NewClient(card)
		changed, err := NewAdapter().ApplyCertificateChange(session, piv.SlotSignature, der)
		want := piv.NotSent
		if standalone != nil {
			want = piv.Unknown
		}
		outcome := requireYubiKeyOutcome(t, err, piv.OperationPutCertificate, adapters.StageWriteCertificate, want)
		if changed || len(outcome.CertificateWrites) != 0 || !errors.Is(err, iso7816.ErrNotTransmitted) {
			t.Fatalf("certificate that was not sent became recovery evidence: %+v", outcome)
		}
	}
}

func TestYubiKeyCertificateNoOpAndApplyWithEndFailure(t *testing.T) {
	der := mustCreateYubiKeyTestCertificate(t)
	endFailure := errors.New("test End failed")
	for _, noOp := range []bool{false, true} {
		var existing []byte
		if noOp {
			existing = iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, der))
		}
		storage := newCertificateStorage(t, existing, nil)
		stubCertificateTestMetadata(t, storage.Card, der)
		enqueueManagementAuth(storage.Card)
		session := newYubiKeyPolicySession(storage.Card)
		session.Client = piv.NewClient(&outcomeTestCard{Card: storage.Card, endErr: endFailure})
		changed, err := NewAdapter().ApplyCertificateChange(session, piv.SlotSignature, der)
		want, writes := piv.Applied, 1
		if noOp {
			want, writes = piv.NotSent, 0
		}
		outcome := requireYubiKeyOutcome(t, err, piv.OperationPutCertificate, "end", want)
		var end *piv.TransactionEndError
		if changed == noOp || !errors.As(err, &end) || !end.CallbackSucceeded ||
			len(outcome.CertificateWrites) != writes || len(storage.writes) != writes {
			t.Fatalf("noOp=%t: operation %+v, changed=%t, writes=%X", noOp, outcome, changed, storage.writes)
		}
	}
}

func TestYubiKeyKeyDeletionNoOpWithEndFailure(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
	mock.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
	endFailure := errors.New("test End failed")
	session := newYubiKeyPolicySession(mock)
	session.Client = piv.NewClient(&outcomeTestCard{Card: mock, endErr: endFailure})
	result, err := NewAdapter().DeleteKeyWithResult(session, piv.SlotSignature)
	requireYubiKeyOutcome(t, err, operationDeleteKey, "end", piv.NotSent)
	if result.Outcome != adapters.KeyDeletionAlreadyAbsent || !errors.Is(err, endFailure) {
		t.Fatalf("undeleted empty slot should retain no-op and End: %+v, %v", result, err)
	}
	requireNoKeyMutation(t, mock)
}
