package safenet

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

func TestSafeNetStandardCredentialRejection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		id     string
		run    func(*adapters.Runtime, string, string) error
		header []byte
		kind   piv.CredentialKind
		step   piv.CredentialStep
	}{
		{"change PIN", piv.OperationChangePIN, admin.ChangePIN, []byte{0x00, 0x24, 0x00, 0x80}, piv.CredentialPIN, piv.CredentialStepChange},
		{"change PUK", piv.OperationChangePUK, admin.ChangePUK, []byte{0x00, 0x24, 0x00, 0x81}, piv.CredentialPUK, piv.CredentialStepChange},
		{"unblock PIN", piv.OperationUnblockPIN, admin.UnblockPIN, []byte{0x00, 0x2C, 0x00, 0x80}, piv.CredentialPUK, piv.CredentialStepResetRetryCounter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetResponse(tc.header[1], nil, 0x63C2)
			runtime := adapters.NewRuntime(adapters.NewSession(piv.NewClient(card)), NewAdapter())
			err := tc.run(runtime, "12345678", "654321")
			requireSafeNetOutcome(t, err, tc.id, "write", piv.Unknown)
			var rejection *piv.CredentialRejectedError
			if !errors.As(err, &rejection) || rejection.Kind != tc.kind || rejection.Step != tc.step ||
				rejection.RetriesLeft != 2 || rejection.Blocked || !errors.Is(err, iso7816.StatusError(0x63C2)) {
				t.Fatalf("unexpected rejection: %v", err)
			}
			if len(card.TransmittedCommands) != 1 || !bytes.HasPrefix(card.TransmittedCommands[0], tc.header) {
				t.Fatalf("sent %d APDUs, want only %X", len(card.TransmittedCommands), tc.header)
			}
		})
	}
}

func TestSafeNetManagementRejectionStaysUnclassified(t *testing.T) {
	card := emulator.NewCard()
	challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, make([]byte, 16)))
	card.EnqueueResponse(0x87, challenge, 0x9000)
	card.EnqueueResponse(0x87, nil, 0x6982)
	session := adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	err := adapters.NewRuntime(session, NewAdapter()).AuthenticateManagementKey()
	var rejection *piv.CredentialRejectedError
	if !errors.Is(err, iso7816.StatusError(0x6982)) || errors.As(err, &rejection) {
		t.Fatalf("error = %v, want unclassified status 6982", err)
	}
	if len(card.TransmittedCommands) != 2 {
		t.Fatalf("sent %d APDUs, want two", len(card.TransmittedCommands))
	}
	for _, command := range card.TransmittedCommands {
		if !bytes.HasPrefix(command, []byte{0x00, 0x87, piv.AlgAES128, 0x9B}) {
			t.Fatal("expected only management GENERAL AUTHENTICATE APDUs")
		}
	}
}
