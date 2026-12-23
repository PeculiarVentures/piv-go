package piv

import (
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func TestSensitiveSecureOperationSuppressesLoggingAtBothBoundaries(t *testing.T) {
	signer := openTestChannel(nil)
	status := []byte{0x99, 0x02, 0x90, 0x00}
	mac, err := aesCMAC(signer.rmac, concatBytes(signer.rMCV[:], status))
	if err != nil {
		t.Fatal(err)
	}
	protected := emulator.BuildSuccessResponse(concatBytes(status, iso7816.EncodeTLV(0x8E, mac[:8])))
	lower, commands := mutationCard(t, mutationResponse{raw: []byte{0x90, 0x00}},
		mutationResponse{raw: []byte{0x61, byte(len(protected) - 2)}}, mutationResponse{raw: protected})
	transport := &suppressibleOperationCard{coordinatedTestCard: lower}
	logger := &recordingLogger{}
	channel := openTestChannel(WithAPDULogger(WithAPDULogger(transport, logger), logger))
	tracker := operation.NewSensitive(OperationImportKey)
	client := NewClient(WithAPDULogger(channel, logger)).withOperation(tracker)
	if err := client.PutData(0x5FC105, make([]byte, 300)); err != nil {
		t.Fatal(err)
	}
	tracker.Confirm()
	if got := tracker.Result().Outcome; got != operation.Applied {
		t.Errorf("operation outcome = %v, want applied", got)
	}
	if len(logger.events) != 0 || transport.suppressed != 3 {
		t.Errorf("logger events = %d, unlogged transport exchanges = %d, want 0 and 3", len(logger.events), transport.suppressed)
	}
	requireOperationHeaders(t, *commands, []byte{0x1C, 0xDB, 0x3F, 0xFF}, []byte{0x0C, 0xDB, 0x3F, 0xFF}, []byte{0, 0xC0, 0, 0})
}

func TestSecureMutationEvidenceUsesAuthenticatedFinalResponse(t *testing.T) {
	signer := openTestChannel(nil)
	status := []byte{0x99, 0x02, 0x69, 0x82}
	mac, err := aesCMAC(signer.rmac, concatBytes(signer.rMCV[:], status))
	if err != nil {
		t.Fatal(err)
	}
	protected := emulator.BuildSuccessResponse(concatBytes(status, iso7816.EncodeTLV(0x8E, mac[:8])))
	badMAC := append([]byte(nil), protected...)
	badMAC[len(badMAC)-3] ^= 0x01
	notSent := fmt.Errorf("test transport rejected frame: %w", iso7816.ErrNotTransmitted)
	for _, tc := range []struct {
		name        string
		long        bool
		replies     []mutationResponse
		outcome     Outcome
		certificate bool
	}{
		{"verified DO99", false, []mutationResponse{{raw: protected}}, Refused, true},
		{"outer status", false, []mutationResponse{{raw: []byte{0x69, 0x82}}}, Unknown, true},
		{"bad response MAC", false, []mutationResponse{{raw: badMAC}}, Unknown, true},
		{"protected continuation fails", false, []mutationResponse{{raw: []byte{0x61, 0x01}}, {err: notSent}}, Unknown, true},
		{"protected command rejected before first frame", false, []mutationResponse{{err: notSent}}, NotSent, false},
		{"synthetic acknowledgement and first lower frame not sent", true, []mutationResponse{{err: notSent}}, NotSent, false},
		{"first lower frame sent but final lower frame not sent", true, []mutationResponse{{raw: []byte{0x90, 0x00}}, {err: notSent}}, Unknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, commands := mutationCard(t, tc.replies...)
			logger := &recordingLogger{}
			channel := openTestChannel(WithAPDULogger(card, logger))
			client := NewClient(WithAPDULogger(channel, logger))
			tracker := operation.New("secure-install")
			tracker.SetStage("write")
			tracker.QualifyRefusal(func(reply operation.CommandEvidence) bool {
				return reply.Header == [4]byte{0x00, 0xDB, 0x3F, 0xFF} && reply.Status == 0x6982
			})
			data := []byte{0x30, 0x00}
			if tc.long {
				data = make([]byte, 300)
			}
			err := client.withOperation(tracker).PutCertificate(SlotAuthentication, data)
			op := requireOperationError(t, finishOperation(tracker, err), "secure-install", "write", tc.outcome)
			if (len(op.CertificateWrites) == 1) != tc.certificate {
				t.Fatalf("certificate evidence = %v, want present %t", op.CertificateWrites, tc.certificate)
			}
			if tc.outcome == Refused && !errors.Is(err, iso7816.StatusError(0x6982)) {
				t.Fatalf("verified status not preserved: %v", err)
			}
			header := []byte{0x0C, 0xDB, 0x3F, 0xFF}
			if tc.long {
				header[0] = 0x1C
			}
			headers := [][]byte{header}
			if len(tc.replies) == 2 {
				if tc.long {
					headers = append(headers, []byte{0x0C, 0xDB, 0x3F, 0xFF})
				} else {
					headers = append(headers, []byte{0x00, 0xC0, 0x00, 0x00})
				}
			}
			requireOperationHeaders(t, *commands, headers...)
		})
	}
}
