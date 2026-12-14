package yubikey

import (
	"bytes"
	"errors"
	"slices"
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
	direct         func() bool
}

func (c *outcomeTestCard) DirectAPDUResponses(transport any) bool {
	return c == transport && (c.direct == nil || c.direct())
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
	requireYubiKeyOutcome(t, err, piv.OperationChangeManagementKey, "end", piv.Applied)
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
	requireYubiKeyOutcome(t, err, piv.OperationDeleteKey, "end", piv.NotSent)
	if result.Outcome != adapters.KeyDeletionAlreadyAbsent || !errors.Is(err, endFailure) {
		t.Fatalf("undeleted empty slot should retain no-op and End: %+v, %v", result, err)
	}
	requireNoKeyMutation(t, mock)
}

func TestYubiKeyCredentialRefusalRequiresExactVersionAndDirectStatus(t *testing.T) {
	for _, method := range []struct {
		id     string
		header [4]byte
		change func(*adapters.Runtime, string, string) error
	}{
		{piv.OperationChangePIN, [4]byte{0, 0x24, 0, 0x80}, admin.ChangePIN},
		{piv.OperationChangePUK, [4]byte{0, 0x24, 0, 0x81}, admin.ChangePUK},
		{piv.OperationUnblockPIN, [4]byte{0, 0x2C, 0, 0x80}, admin.UnblockPIN},
	} {
		for _, tc := range []struct {
			name       string
			writeSW    uint16
			version    []byte
			versionSW  uint16
			opaque     bool
			want       piv.Outcome
			ins        []byte
			credential bool
		}{
			{name: "qualified", writeSW: 0x63C2, version: []byte{4, 2, 8}, versionSW: 0x9000, want: piv.Refused, ins: []byte{method.header[1], 0xFD}, credential: true},
			{name: "same reader other version", writeSW: 0x63C2, version: []byte{5, 4, 3}, versionSW: 0x9000, want: piv.Unknown, ins: []byte{method.header[1], 0xFD}, credential: true},
			{name: "extra version byte", writeSW: 0x63C2, version: []byte{4, 2, 8, 0}, versionSW: 0x9000, want: piv.Unknown, ins: []byte{method.header[1], 0xFD}, credential: true},
			{name: "version continuation", writeSW: 0x63C2, version: []byte{4, 2, 8}, versionSW: 0x6101, want: piv.Unknown, ins: []byte{method.header[1], 0xFD}, credential: true},
			{name: "opaque version", writeSW: 0x63C2, version: []byte{4, 2, 8}, versionSW: 0x9000, opaque: true, want: piv.Unknown, ins: []byte{method.header[1], 0xFD}, credential: true},
			{name: "status continuation", writeSW: 0x6101, version: []byte{4, 2, 8}, versionSW: 0x9000, want: piv.Unknown, ins: []byte{method.header[1], 0xC0}},
			{name: "other retry count", writeSW: 0x63C1, want: piv.Unknown, ins: []byte{method.header[1]}, credential: true},
			{name: "blocked", writeSW: 0x6983, want: piv.Unknown, ins: []byte{method.header[1]}, credential: true},
			{name: "success", writeSW: 0x9000, ins: []byte{method.header[1]}},
		} {
			t.Run(method.id+"/"+tc.name, func(t *testing.T) {
				mock := emulator.NewCard()
				mock.SetResponse(method.header[1], nil, tc.writeSW)
				mock.SetResponse(0xFD, tc.version, tc.versionSW)
				mock.SetResponse(0xC0, nil, 0x63C2)
				session := newYubiKeyPolicySession(mock)
				session.ReaderName = "YubiKey 4 (4.2.8)"
				direct := true
				session.Client = piv.NewClient(&outcomeTestCard{Card: mock, direct: func() bool { return direct }, transmitBefore: func(cmd []byte) error {
					direct = !tc.opaque || cmd[1] != 0xFD
					if !mock.InTransaction || cmd[1] == 0xA4 {
						t.Fatalf("qualification must use the already selected PIV transaction: %X", cmd[:4])
					}
					if cmd[1] == method.header[1] && !bytes.Equal(cmd[:4], method.header[:]) {
						t.Fatalf("unexpected credential header: %X", cmd[:4])
					}
					return nil
				}})
				err := method.change(adapters.NewRuntime(session, NewAdapter()), "11223344", "55667788")
				if tc.writeSW == 0x9000 {
					if err != nil {
						t.Fatal(err)
					}
				} else {
					requireYubiKeyOutcome(t, err, method.id, "write", tc.want)
				}
				var credential *piv.CredentialRejectedError
				if errors.As(err, &credential) != tc.credential {
					t.Fatalf("credential classification changed: %v", err)
				}
				var ins []byte
				for _, cmd := range mock.TransmittedCommands {
					ins = append(ins, cmd[1])
				}
				if !bytes.Equal(ins, tc.ins) || mock.InTransaction {
					t.Fatalf("APDUs %X, want %X and completed transaction", ins, tc.ins)
				}
			})
		}
	}
}

func TestYubiKeyCredentialTransportStatusDoesNotTriggerQualification(t *testing.T) {
	mock := emulator.NewCard()
	mock.RegisterINSHandler(0x24, func(*emulator.Card, []byte) ([]byte, error) {
		return nil, iso7816.StatusError(0x63C2)
	})
	mock.SetSuccessResponse(0xFD, []byte{4, 2, 8})
	err := NewAdapter().ChangePIN(newYubiKeyPolicySession(mock), "112233", "445566")
	requireYubiKeyOutcome(t, err, piv.OperationChangePIN, "write", piv.Unknown)
	if !errors.Is(err, iso7816.StatusError(0x63C2)) || findCommand(mock, 0xFD) != nil {
		t.Fatalf("transport failure was used as refusal evidence: %v", err)
	}
}

func TestYubiKeyCertificateOutcomeRequiresCompanionWriteProof(t *testing.T) {
	der := mustCreateYubiKeyTestCertificate(t)
	stale, err := piv.EncodeRecoveredPublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	endFailure := errors.New("test End failed")
	for _, want := range []piv.Outcome{piv.Applied, piv.Unknown} {
		storage := newCertificateStorage(t, nil, stale)
		stubCertificateTestMetadata(t, storage.Card, der)
		enqueueManagementAuth(storage.Card)
		direct := true
		card := &outcomeTestCard{
			Card: storage.Card, endErr: endFailure, direct: func() bool { return direct },
			transmitBefore: func(command []byte) error {
				direct = want == piv.Applied || command[1] != 0xDB || len(storage.writes) != 0
				return nil
			},
		}
		session := newYubiKeyPolicySession(storage.Card)
		session.Client = piv.NewClient(card)
		changed, err := NewAdapter().ApplyCertificateChange(session, piv.SlotSignature, der)
		outcome := requireYubiKeyOutcome(t, err, piv.OperationPutCertificate, "end", want)
		if !errors.Is(err, endFailure) || !changed || len(outcome.CertificateWrites) != 1 ||
			len(storage.writes) != 2 || storage.TransmittedCommands[len(storage.TransmittedCommands)-1][1] != 0xDB {
			t.Fatalf("outcome=%+v, changed=%t, writes=%X", outcome, changed, storage.writes)
		}
	}
}

func TestYubiKeyKeyOutcomeRequiresCompanionWriteProof(t *testing.T) {
	const slot = piv.SlotSignature
	standardTag, _ := piv.ObjectIDForSlot(slot)
	standaloneTag, _ := PublicKeyObjectID(slot)
	der := mustCreateYubiKeyTestCertificate(t)
	previousCert := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, der))
	standalone, err := piv.EncodeRecoveredPublicKeyObject(piv.AlgECCP256, &fixedScalarP256Key().PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	endFailure := errors.New("test End failed")
	for _, operationID := range []string{piv.OperationGenerateKey, piv.OperationImportKey} {
		for _, tc := range []struct {
			name        string
			legacy      bool
			opaqueWrite int
			want        piv.Outcome
		}{
			{name: "all writes confirmed", want: piv.Applied},
			{name: "standalone clear unconfirmed", opaqueWrite: 1, want: piv.Unknown},
			{name: "certificate clear unconfirmed", opaqueWrite: 2, want: piv.Unknown},
			{name: "legacy certificate clear superseded", legacy: true, opaqueWrite: 1, want: piv.Applied},
			{name: "legacy public key write unconfirmed", legacy: true, opaqueWrite: 2, want: piv.Unknown},
		} {
			t.Run(operationID+"/"+tc.name, func(t *testing.T) {
				generate := operationID == piv.OperationGenerateKey
				point := yubiKeyTestPoint(t)
				storage := newCertificateStorage(t, previousCert, standalone)
				wantWrites := []uint{standaloneTag, standardTag}
				if tc.legacy {
					storage.readError[standaloneTag] = iso7816.SwWrongData
					storage.SetResponse(0xF7, nil, iso7816.SwInsNotSupported)
					storage.SetSuccessResponse(0xFD, []byte{4, 3, 7})
					wantWrites = []uint{standardTag, standardTag}
				} else {
					storage.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, generate, point))
				}
				storage.SetSuccessResponse(0x47, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
				storage.SetSuccessResponse(InsImportKey, nil)
				enqueueManagementAuth(storage.Card)

				direct := true
				card := &outcomeTestCard{
					Card: storage.Card, endErr: endFailure, direct: func() bool { return direct },
					transmitBefore: func(command []byte) error {
						direct = command[1] != 0xDB || len(storage.writes)+1 != tc.opaqueWrite
						return nil
					},
				}
				session := newYubiKeyPolicySession(storage.Card)
				session.Client = piv.NewClient(card)
				adapter := NewAdapter()
				var err error
				if generate {
					_, err = adapter.GenerateKey(session, slot, piv.AlgECCP256, 0, 0)
				} else {
					err = adapter.ImportKey(session, slot, piv.AlgECCP256, fixedScalarP256Key(), 0, 0)
				}

				requireYubiKeyOutcome(t, err, operationID, "end", tc.want)
				var end *piv.TransactionEndError
				if !errors.Is(err, endFailure) || !errors.As(err, &end) || !end.CallbackSucceeded ||
					!slices.Equal(storage.writes, wantWrites) {
					t.Fatalf("writes=%X, want %X after successful callback, err=%v", storage.writes, wantWrites, err)
				}
			})
		}
	}
}
