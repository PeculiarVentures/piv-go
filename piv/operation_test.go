package piv

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func TestOperationErrorWithoutCause(t *testing.T) {
	for _, err := range []*OperationError{nil, {}} {
		if err.Error() == "" {
			t.Fatal("operation error without a cause has an empty message")
		}
		if errors.Unwrap(err) != nil {
			t.Fatal("operation error without a cause unwraps to an error")
		}
	}
}

func TestDirectMutationReportsNamedOperation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header []byte
		call   func(*Client) error
	}{
		{OperationChangePIN, []byte{0x00, 0x24, 0x00, 0x80}, func(c *Client) error { return c.ChangePIN("123456", "654321") }},
		{OperationChangePUK, []byte{0x00, 0x24, 0x00, 0x81}, func(c *Client) error { return c.ChangePUK("12345678", "87654321") }},
		{OperationUnblockPIN, []byte{0x00, 0x2C, 0x00, 0x80}, func(c *Client) error { return c.UnblockPIN("12345678", "654321") }},
		{OperationReset, []byte{0x00, 0xFB, 0x00, 0x00}, (*Client).Reset},
		{OperationGenerateKey, []byte{0x00, 0x47, 0x00, 0x9A}, func(c *Client) error { _, err := c.GenerateKeyPair(SlotAuthentication, AlgEd25519); return err }},
		{OperationImportKey, []byte{0x00, 0xFE, AlgEd25519, 0x9A}, func(c *Client) error {
			return c.ImportKey(SlotAuthentication, AlgEd25519, ed25519.NewKeyFromSeed(make([]byte, 32)), 0, 0)
		}},
		{OperationPutData, []byte{0x00, 0xDB, 0x3F, 0xFF}, func(c *Client) error { return c.PutData(0x5FC105, nil) }},
		{OperationPutCertificate, []byte{0x00, 0xDB, 0x3F, 0xFF}, func(c *Client) error { return c.PutCertificate(SlotAuthentication, []byte{0x30, 0x00}) }},
		{OperationDeleteCertificate, []byte{0x00, 0xDB, 0x3F, 0xFF}, func(c *Client) error { return c.DeleteCertificate(SlotAuthentication) }},
		{OperationStoreGeneratedPublicKey, []byte{0x00, 0xDB, 0x3F, 0xFF}, func(c *Client) error {
			return c.StoreGeneratedPublicKey(SlotAuthentication, AlgEd25519, &OpaquePublicKey{Algorithm: AlgEd25519, Raw: make([]byte, 32)})
		}},
	} {
		for _, status := range []uint16{0x63C2, 0x6300, 0x6581, 0x6982, 0x6983, 0x6A80, 0x6F00, 0x6F01} {
			t.Run(fmt.Sprintf("%s/%04x", tc.name, status), func(t *testing.T) {
				card := emulator.NewCard()
				card.SetResponse(tc.header[1], nil, status)
				err := tc.call(NewClient(card))
				op := requireOperationError(t, err, tc.name, "write", Unknown)
				if !errors.Is(err, iso7816.StatusError(status)) || op.Err.Error() != err.Error() {
					t.Fatalf("status or text lost in %v", err)
				}
				requireOperationHeaders(t, card.TransmittedCommands, tc.header)
			})
		}
	}
}

func TestMutationPreflightAndPostWriteValidation(t *testing.T) {
	card := emulator.NewCard()
	client := NewClient(card)
	for _, tc := range []struct {
		name string
		err  error
	}{
		{OperationChangePIN, client.ChangePIN("123456789", "654321")},
		{OperationChangePUK, client.ChangePUK("123456789", "87654321")},
		{OperationUnblockPIN, client.UnblockPIN("123456789", "654321")},
		{OperationImportKey, client.ImportKey(SlotAuthentication, AlgEd25519, nil, 0, 0)},
		{OperationPutCertificate, client.PutCertificate(Slot(0), nil)},
		{OperationDeleteCertificate, client.DeleteCertificate(Slot(0))},
		{OperationStoreGeneratedPublicKey, client.StoreGeneratedPublicKey(SlotAuthentication, AlgEd25519, nil)},
	} {
		requireOperationError(t, tc.err, tc.name, "validation", NotSent)
	}
	_, err := client.GenerateKeyPairWithPolicies(SlotAuthentication, AlgEd25519, 0xFF, 0)
	requireOperationError(t, err, OperationGenerateKey, "validation", NotSent)
	requireOperationHeaders(t, card.TransmittedCommands)

	card.SetSuccessResponse(0x47, nil)
	_, err = client.GenerateKeyPair(SlotAuthentication, AlgEd25519)
	requireOperationError(t, err, OperationGenerateKey, "verification", Unknown)
	requireOperationHeaders(t, card.TransmittedCommands, []byte{0x00, 0x47, 0x00, 0x9A})
}

type mutationResponse struct {
	raw []byte
	err error
}

func mutationCard(t *testing.T, replies ...mutationResponse) (*coordinatedTestCard, *[][]byte) {
	t.Helper()
	var commands [][]byte
	card := &coordinatedTestCard{transmit: func(command []byte) ([]byte, error) {
		index := len(commands)
		commands = append(commands, append([]byte(nil), command...))
		if index >= len(replies) {
			t.Errorf("unexpected exchange %d, INS %02X", index, command[1])
			return nil, errors.New("unexpected test exchange")
		}
		return replies[index].raw, replies[index].err
	}}
	return card, &commands
}

func TestCertificateEvidenceRequiresPossibleFinalTargetFrame(t *testing.T) {
	notSent := fmt.Errorf("test retired: %w", iso7816.ErrNotTransmitted)
	lost := errors.New("test connection lost")
	succeeded := mutationResponse{raw: []byte{0x90, 0x00}}
	for _, tc := range []struct {
		name        string
		long        bool
		replies     []mutationResponse
		outcome     Outcome
		certificate bool
		cause       error
	}{
		{"rejected before transmit", false, []mutationResponse{{err: notSent}}, NotSent, false, notSent},
		{"lost first response", false, []mutationResponse{{err: lost}}, Unknown, true, lost},
		{"short response", false, []mutationResponse{{raw: []byte{0x90}}}, Unknown, true, nil},
		{"response and error", false, []mutationResponse{{raw: []byte{0x90, 0x00}, err: notSent}}, Unknown, true, notSent},
		{"continuation before marker", false, []mutationResponse{{raw: []byte{0x61, 0x04}}, {err: notSent}}, Unknown, true, notSent},
		{"continued status", false, []mutationResponse{{raw: []byte{0x61, 0x04}}, {raw: []byte{0x6A, 0x80}}}, Unknown, true, iso7816.StatusError(0x6A80)},
		{"first chunk rejected", true, []mutationResponse{{raw: []byte{0x6A, 0x80}}}, Unknown, false, iso7816.StatusError(0x6A80)},
		{"final chunk not sent", true, []mutationResponse{succeeded, {err: notSent}}, Unknown, false, notSent},
		{"final chunk response lost", true, []mutationResponse{succeeded, {err: lost}}, Unknown, true, lost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte{0x30, 0x00}
			if tc.long {
				data = make([]byte, 300)
			}
			card, commands := mutationCard(t, tc.replies...)
			client := NewClient(WithAPDULogger(card, &recordingLogger{}))
			err := client.PutCertificate(SlotSignature, data)
			op := requireOperationError(t, err, OperationPutCertificate, "write", tc.outcome)
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("error = %v, want cause %v", err, tc.cause)
			}
			if tc.certificate {
				tag, _ := ObjectIDForSlot(SlotSignature)
				want := CertificateWriteEvidence{Slot: SlotSignature, Object: tag}
				if len(op.CertificateWrites) != 1 || op.CertificateWrites[0] != want {
					t.Fatalf("certificate evidence = %v, want %v", op.CertificateWrites, want)
				}
			} else if len(op.CertificateWrites) != 0 {
				t.Fatalf("unexpected certificate evidence: %v", op.CertificateWrites)
			}
			want := [][]byte{{0x00, 0xDB, 0x3F, 0xFF}}
			if tc.long {
				want[0][0] = 0x10
			}
			if len(tc.replies) == 2 {
				header := []byte{0x00, 0xDB, 0x3F, 0xFF}
				if !tc.long {
					header = []byte{0x00, 0xC0, 0x00, 0x00}
				}
				want = append(want, header)
			}
			requireOperationHeaders(t, *commands, want...)
		})
	}
}

func TestNamedOperationUsesOwnPostconditionAfterEnd(t *testing.T) {
	end := errors.New("test End failed")
	for _, tc := range []struct {
		name       string
		body       func(*Client, *operation.Tracker) error
		outcome    Outcome
		calls      int32
		wantTarget bool
	}{
		{"no-op", func(*Client, *operation.Tracker) error { return nil }, NotSent, 0, false},
		{"read-only callback", func(c *Client, _ *operation.Tracker) error {
			_, err := c.GetData(0x5FC105)
			return err
		}, NotSent, 1, false},
		{"write with verified postcondition", func(c *Client, tracker *operation.Tracker) error {
			if err := c.PutCertificate(SlotAuthentication, []byte{0x30, 0x00}); err != nil {
				return err
			}
			tracker.Confirm()
			return nil
		}, Applied, 1, true},
		{"write with unverified postcondition", func(c *Client, _ *operation.Tracker) error {
			return c.PutCertificate(SlotAuthentication, []byte{0x30, 0x00})
		}, Unknown, 1, true},
		{"unannotated execute", func(c *Client, tracker *operation.Tracker) error {
			if _, err := c.Execute(&iso7816.Command{Ins: 0xFF, Le: -1}); err != nil {
				return err
			}
			if err := c.PutCertificate(SlotAuthentication, []byte{0x30, 0x00}); err != nil {
				return err
			}
			tracker.Confirm()
			return nil
		}, Unknown, 2, true},
		{"only preparation, mirror and rollback", func(c *Client, tracker *operation.Tracker) error {
			for _, role := range []operation.Role{operation.Prepare, operation.Restore} {
				step := operation.Step{Role: role, Slot: byte(SlotAuthentication), Object: 0x5FC105, Certificate: true}
				if err := c.withOperationStep(step).PutData(0x5FC105, []byte{0x53, 0x00}); err != nil {
					return err
				}
			}
			tracker.Confirm()
			return nil
		}, Unknown, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &transactionCard{end: func() error { return end }}
			tracker := operation.New("test-install")
			client := NewClient(card).withOperation(tracker)
			err := client.WithTransaction(context.Background(), func(scoped *Client) error {
				return tc.body(scoped, tracker)
			})
			err = finishOperation(tracker, err)
			op := requireOperationError(t, err, "test-install", "end", tc.outcome)
			var endError *TransactionEndError
			if !errors.As(err, &endError) || !endError.CallbackSucceeded || !errors.Is(err, end) || card.commands.Load() != tc.calls {
				t.Fatalf("error = %v, commands = %d", err, card.commands.Load())
			}
			if (len(op.CertificateWrites) == 1) != tc.wantTarget {
				t.Fatalf("certificate evidence = %v, want target evidence %t", op.CertificateWrites, tc.wantTarget)
			}
		})
	}
}

func TestScopedClientKeepsNamedOperationsSeparate(t *testing.T) {
	notSent := fmt.Errorf("test not delivered: %w", iso7816.ErrNotTransmitted)
	card, commands := mutationCard(t, mutationResponse{raw: []byte{0x90, 0x00}}, mutationResponse{err: notSent})
	client := NewClient(card)
	var scope *Client
	err := client.WithTransaction(context.Background(), func(scoped *Client) error {
		scope = scoped
		if err := scoped.ChangePIN("123456", "654321"); err != nil {
			return err
		}
		return scoped.UnblockPIN("12345678", "123456")
	})
	requireOperationError(t, err, OperationUnblockPIN, "write", NotSent)
	if !errors.Is(err, notSent) {
		t.Fatalf("original cause lost: %v", err)
	}
	err = scope.Reset()
	requireOperationError(t, err, OperationReset, "write", NotSent)
	if !errors.Is(err, errTransactionEnded) {
		t.Fatalf("expired scope error = %v", err)
	}
	requireOperationHeaders(t, *commands, []byte{0x00, 0x24, 0x00, 0x80}, []byte{0x00, 0x2C, 0x00, 0x80})
}

func TestMutationRefusalUsesEvidenceFromSoleDirectWrite(t *testing.T) {
	end := errors.New("test End failed")
	ok := mutationResponse{raw: []byte{0x90, 0x00}}
	rejected := mutationResponse{raw: []byte{0x63, 0xC2}}
	for _, tc := range []struct {
		name    string
		replies []mutationResponse
		prepare bool
		want    Outcome
	}{
		{"direct write", []mutationResponse{rejected}, false, Refused},
		{"prior successful write", []mutationResponse{ok, rejected}, true, Unknown},
		{"continuation refusal", []mutationResponse{{raw: []byte{0x61, 0x01}}, rejected}, false, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, _ := mutationCard(t, tc.replies...)
			card.end = func() error { return end }
			tracker := operation.New("qualified-change")
			tracker.SetStage("write")
			tracker.QualifyRefusal(func(reply operation.CommandEvidence) bool {
				return reply.Header == [4]byte{0x00, 0x24, 0x00, 0x80} && reply.Step.Stage == "write" && reply.Status == 0x63C2
			})
			err := NewClient(card).withOperation(tracker).WithTransaction(context.Background(), func(c *Client) error {
				if tc.prepare {
					step := operation.Step{Role: operation.Prepare}
					if err := c.withOperationStep(step).PutData(0x5FC105, nil); err != nil {
						return err
					}
				}
				return c.ChangePIN("123456", "654321")
			})
			err = finishOperation(tracker, err)
			requireOperationError(t, err, "qualified-change", "write", tc.want)
			var endError *TransactionEndError
			if !errors.As(err, &endError) || endError.CallbackSucceeded || !errors.Is(err, end) ||
				!errors.Is(err, iso7816.StatusError(0x63C2)) {
				t.Fatalf("error chain = %v", err)
			}
			var credential *CredentialRejectedError
			if errors.As(err, &credential) != (tc.name != "continuation refusal") {
				t.Fatalf("unexpected credential rejection: %v", err)
			}
		})
	}
}

func TestNamedWriteHonorsBeginFailureAndCancellation(t *testing.T) {
	begin := errors.New("test Begin failed")
	card := &transactionCard{begin: func() error { return begin }}
	client := NewClient(card)
	call := func(*Client) error { t.Fatal("transaction callback ran"); return nil }
	tracker := operation.New("write-before-begin")
	tracker.SetStage("begin")
	err := client.withOperation(tracker).WithTransaction(context.Background(), call)
	requireOperationError(t, finishOperation(tracker, err), "write-before-begin", "begin", NotSent)
	if !errors.Is(err, begin) {
		t.Fatalf("Begin error = %v", err)
	}
	tracker = operation.New("canceled-write")
	tracker.SetStage("begin")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = client.withOperation(tracker).WithTransaction(ctx, call)
	requireOperationError(t, finishOperation(tracker, err), "canceled-write", "begin", NotSent)
	if !errors.Is(err, context.Canceled) || card.begun.Load() != 1 || card.commands.Load() != 0 {
		t.Fatalf("canceled Begin error = %v, begins = %d, commands = %d", err, card.begun.Load(), card.commands.Load())
	}
}

func TestCoordinatorKeepsAutomaticWriteChunksTogether(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		t.Run(fmt.Sprintf("inside transaction %t", scoped), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var coordinator ConnectionCoordinator
				sent, resume := make(chan struct{}), make(chan struct{})
				headers := make(chan [4]byte, 3)
				card := &coordinatedTestCard{transmit: func(command []byte) ([]byte, error) {
					headers <- [4]byte(command)
					if command[0] == 0x10 {
						close(sent)
						<-resume
					}
					return []byte{0x90, 0x00}, nil
				}}
				first := NewClientWithCoordinator(card, &coordinator)
				second := NewClientWithCoordinator(card, &coordinator)
				write := func(c *Client) error { return c.PutData(0x5FC105, make([]byte, 300)) }
				firstResult := make(chan error, 1)
				go func() {
					if scoped {
						firstResult <- first.WithTransaction(context.Background(), write)
					} else {
						firstResult <- write(first)
					}
				}()
				<-sent
				secondResult := make(chan error, 1)
				go func() { secondResult <- second.Select() }()
				synctest.Wait()
				close(resume)
				if err := <-firstResult; err != nil {
					t.Fatal(err)
				}
				if err := <-secondResult; err != nil {
					t.Fatal(err)
				}
				for _, want := range [][4]byte{{0x10, 0xDB, 0x3F, 0xFF}, {0x00, 0xDB, 0x3F, 0xFF}, {0x00, 0xA4, 0x04, 0x00}} {
					if got := <-headers; got != want {
						t.Fatalf("header = %X, want %X", got, want)
					}
				}
			})
		})
	}
}

func requireOperationError(t *testing.T, err error, operation, stage string, outcome Outcome) *OperationError {
	t.Helper()
	op, ok := err.(*OperationError)
	if !ok || op.Operation != operation || op.Stage != stage || op.Outcome != outcome {
		t.Fatalf("error = %#v, want operation %q at %q with outcome %d", err, operation, stage, outcome)
	}
	return op
}

func requireOperationHeaders(t *testing.T, commands [][]byte, headers ...[]byte) {
	t.Helper()
	if len(commands) != len(headers) {
		t.Fatalf("sent %d APDUs, want %d", len(commands), len(headers))
	}
	for i, header := range headers {
		if !bytes.HasPrefix(commands[i], header) {
			t.Errorf("command %d does not have the expected header %X", i, header)
		}
	}
}
