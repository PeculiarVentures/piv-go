package piv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

type opaqueOperationCard struct{ Card }

type embeddingOperationCard struct {
	*emulator.Card
	transport Card
}

func (c *embeddingOperationCard) Transmit(command []byte) ([]byte, error) {
	return c.transport.Transmit(command)
}

type suppressibleOperationCard struct {
	*coordinatedTestCard
	suppressed int
}

func (c *suppressibleOperationCard) DirectAPDUResponses(transport any) bool { return c == transport }

func (c *suppressibleOperationCard) TransmitWithoutAPDULogging(transport any, command []byte) ([]byte, bool, error) {
	if c != transport {
		return nil, false, nil
	}
	c.suppressed++
	raw, err := c.Transmit(command)
	return raw, true, err
}

func TestSensitiveOperationSuppressesAPDULoggingOnlyInItsScope(t *testing.T) {
	success := mutationResponse{raw: []byte{0x90, 0x00}}
	lower, commands := mutationCard(t, success, mutationResponse{raw: []byte{0x61, 0x01}}, success, success, success)
	transport := &suppressibleOperationCard{coordinatedTestCard: lower}
	logger := &recordingLogger{}
	client := NewClient(WithAPDULogger(WithAPDULogger(transport, logger), logger))
	tracker := operation.NewSensitive(OperationImportKey)
	err := client.WithTransaction(context.Background(), func(tx *Client) error {
		if err := tx.Select(); err != nil {
			return err
		}
		scoped := tx.withOperation(tracker)
		if err := scoped.withOperationStep(operation.Step{Role: operation.Present}).VerifyPIN("123456"); err != nil {
			return err
		}
		// PutData creates a child operation tracker for the target write.
		if err := scoped.PutData(0x5FC105, []byte{0x5A}); err != nil {
			return err
		}
		tracker.Confirm()
		return tx.Select()
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := tracker.Result().Outcome; got != operation.Applied {
		t.Errorf("operation outcome = %v, want applied", got)
	}
	if transport.suppressed != 3 {
		t.Errorf("unlogged transport exchanges = %d, want 3", transport.suppressed)
	}
	if len(logger.events) != 8 {
		t.Errorf("logger events = %d, want 8", len(logger.events))
	}
	for _, event := range logger.events {
		if event.Direction == "->" && (len(event.Payload) < 2 || event.Payload[1] != 0xA4) {
			t.Error("a non-SELECT request reached the logger")
		}
	}
	requireOperationHeaders(t, *commands, []byte{0, 0xA4, 4, 0}, []byte{0, 0x20, 0, 0x80},
		[]byte{0, 0xC0, 0, 0}, []byte{0, 0xDB, 0x3F, 0xFF}, []byte{0, 0xA4, 4, 0})
}

func TestOpaqueDecoratorCannotProveDirectRefusal(t *testing.T) {
	signer := openTestChannel(nil)
	status := []byte{0x99, 0x02, 0x69, 0x82}
	mac, err := aesCMAC(signer.rmac, concatBytes(signer.rMCV[:], status))
	if err != nil {
		t.Fatal(err)
	}
	protected := emulator.BuildSuccessResponse(concatBytes(status, iso7816.EncodeTLV(0x8E, mac[:8])))
	builtIn := func(card Card) Card { return openTestChannel(card) }
	for _, tc := range []struct {
		name    string
		card    func(Card) Card
		long    bool
		outcome Outcome
	}{
		{"visible direct transport", builtIn, false, Refused},
		{"visible command fragments", builtIn, true, Unknown},
		{"opaque secure channel", func(lower Card) Card {
			return opaqueOperationCard{openTestChannel(lower)}
		}, true, Unknown},
		{"unattested wrapper with embedded emulator", func(lower Card) Card {
			return &embeddingOperationCard{Card: emulator.NewCard(), transport: openTestChannel(lower)}
		}, true, Unknown},
		{"opaque lower transport", func(lower Card) Card {
			return openTestChannel(opaqueOperationCard{lower})
		}, false, Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := []mutationResponse{{raw: protected}}
			wantHeaders := [][]byte{{0x0C, 0xDB, 0x3F, 0xFF}}
			if tc.long {
				replies = append([]mutationResponse{{raw: []byte{0x90, 0x00}}}, replies...)
				wantHeaders = append([][]byte{{0x1C, 0xDB, 0x3F, 0xFF}}, wantHeaders...)
			}
			lower, commands := mutationCard(t, replies...)
			tracker := operation.New("test-named-write")
			tracker.QualifyRefusal(func(reply operation.CommandEvidence) bool {
				return reply.Header == [4]byte{0x00, 0xDB, 0x3F, 0xFF} && reply.Status == 0x6982
			})
			value := []byte{1}
			if tc.long {
				value = bytes.Repeat([]byte{1}, 243)
			}
			client := NewClient(WithAPDULogger(tc.card(lower), &recordingLogger{})).withOperation(tracker)
			err := client.PutData(0x5FC105, value)
			requireOperationError(t, finishOperation(tracker, err), "test-named-write", "validation", tc.outcome)
			if !errors.Is(err, iso7816.StatusError(0x6982)) {
				t.Fatalf("authenticated status missing: %v", err)
			}
			requireOperationHeaders(t, *commands, wantHeaders...)
		})
	}
}

func TestOpaqueTransportRequiresAttestationForApplied(t *testing.T) {
	endFailure := errors.New("test End failed")
	notSent := fmt.Errorf("test access rejected: %w", iso7816.ErrNotTransmitted)
	for _, tc := range []struct {
		name    string
		reply   mutationResponse
		opaque  bool
		outcome Outcome
		wantErr error
		stage   string
	}{
		{"direct final success", mutationResponse{raw: []byte{0x90, 0x00}}, false, Applied, endFailure, "end"},
		{"opaque final success", mutationResponse{raw: []byte{0x90, 0x00}}, true, Unknown, endFailure, "end"},
		{"opaque frame not sent", mutationResponse{err: notSent}, true, NotSent, notSent, "write"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lower, commands := mutationCard(t, tc.reply)
			lower.end = func() error { return endFailure }
			var card Card = lower
			if tc.opaque {
				card = opaqueOperationCard{card}
			}
			tracker := operation.New("test-named-write")
			tracker.SetStage("write")
			err := NewClient(card).withOperation(tracker).WithTransaction(context.Background(), func(c *Client) error {
				if err := c.PutData(0x5FC105, nil); err != nil {
					return err
				}
				tracker.Confirm()
				return nil
			})
			requireOperationError(t, finishOperation(tracker, err), "test-named-write", tc.stage, tc.outcome)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			requireOperationHeaders(t, *commands, []byte{0x00, 0xDB, 0x3F, 0xFF})
		})
	}
}
