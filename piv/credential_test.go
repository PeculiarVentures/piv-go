package piv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func TestCredentialRejectionForStandardCommands(t *testing.T) {
	commands := []struct {
		name   string
		run    func(*Client) error
		header []byte
		kind   CredentialKind
		step   CredentialStep
		prefix string
	}{
		{"verify PIN", func(c *Client) error { return c.VerifyPIN("123456") },
			[]byte{0x00, 0x20, 0x00, 0x80}, CredentialPIN, CredentialStepVerify, "piv: verify pin: "},
		{"verify PIN with card reference", func(c *Client) error { return c.VerifyPINWithType(PINTypeCard, "123456") },
			[]byte{0x00, 0x20, 0x00, 0x80}, CredentialPIN, CredentialStepVerify, "piv: verify pin: "},
		{"change PIN", func(c *Client) error { return c.ChangePIN("123456", "654321") },
			[]byte{0x00, 0x24, 0x00, 0x80}, CredentialPIN, CredentialStepChange, "piv: change pin: "},
		{"change PUK", func(c *Client) error { return c.ChangePUK("12345678", "87654321") },
			[]byte{0x00, 0x24, 0x00, 0x81}, CredentialPUK, CredentialStepChange, "piv: change puk: "},
		{"unblock PIN", func(c *Client) error { return c.UnblockPIN("12345678", "654321") },
			[]byte{0x00, 0x2C, 0x00, 0x80}, CredentialPUK, CredentialStepResetRetryCounter, "piv: unblock pin: "},
	}
	statuses := []struct {
		name       string
		sw         uint16
		continued  bool
		rejected   bool
		retries    int
		blocked    bool
		statusText string
	}{
		{name: "success", sw: 0x9000},
		{name: "two retries left", sw: 0x63C2, rejected: true, retries: 2, statusText: "unknown status"},
		{name: "last try", sw: 0x63C0, rejected: true, blocked: true, statusText: "unknown status"},
		{name: "blocked", sw: 0x6983, rejected: true, retries: -1, blocked: true, statusText: "authentication method blocked"},
		{name: "continued retry status", sw: 0x63C2, continued: true, statusText: "unknown status"},
		{name: "continued blocked status", sw: 0x6983, continued: true, statusText: "authentication method blocked"},
		{name: "security status", sw: 0x6982, statusText: "security status not satisfied"},
		{name: "wrong data", sw: 0x6A80, statusText: "wrong data"},
		{name: "absent reference", sw: 0x6A88, statusText: "referenced data not found"},
		{name: "generic warning", sw: 0x6300, statusText: "unknown status"},
	}
	for _, command := range commands {
		for _, status := range statuses {
			t.Run(command.name+"/"+status.name, func(t *testing.T) {
				card := emulator.NewCard()
				headers := [][]byte{command.header}
				if status.continued {
					card.SetResponse(command.header[1], nil, 0x6101)
					card.SetResponse(0xC0, nil, status.sw)
					headers = append(headers, []byte{0x00, 0xC0, 0x00, 0x00})
				} else {
					card.SetResponse(command.header[1], nil, status.sw)
				}
				err := command.run(NewClient(card))
				requireCredentialHeaders(t, card.TransmittedCommands, headers...)
				if status.sw == 0x9000 {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				requireCredentialStatus(t, err, status.sw)
				var rejection *CredentialRejectedError
				if errors.As(err, &rejection) != status.rejected {
					t.Fatalf("error = %v, want typed rejection: %t", err, status.rejected)
				}
				if rejection != nil && (rejection.Kind != command.kind || rejection.Step != command.step ||
					rejection.RetriesLeft != status.retries || rejection.Blocked != status.blocked) {
					t.Fatalf("rejection fields = %+v", *rejection)
				}
				prefix := command.prefix
				if command.step == CredentialStepVerify && status.sw&0xFFF0 == 0x63C0 {
					prefix += fmt.Sprintf("wrong PIN, %d retries remaining: ", status.sw&0x000F)
				}
				want := fmt.Sprintf("%siso7816: status %04X: %s", prefix, status.sw, status.statusText)
				if got := err.Error(); got != want {
					t.Errorf("error text = %q, want %q", got, want)
				}
			})
		}
	}
}

func TestCredentialRejectionRequiresNamedPINPresentation(t *testing.T) {
	command := func(p1 byte, p2 byte, data []byte) *iso7816.Command {
		return &iso7816.Command{Ins: 0x20, P1: p1, P2: p2, Data: data, Le: -1}
	}
	for _, tc := range []struct {
		name   string
		run    func(*Client) error
		header []byte
		sw     uint16
	}{
		{"select", (*Client).Select, []byte{0x00, 0xA4, 0x04, 0x00}, 0x63C2},
		{"PUK verify", func(c *Client) error { return c.VerifyPINWithType(PINTypePUK, "12345678") },
			[]byte{0x00, 0x20, 0x00, 0x81}, 0x63C2},
		{"another reference", func(c *Client) error { return c.VerifyPINWithType(0x96, "12345678") },
			[]byte{0x00, 0x20, 0x00, 0x96}, 0x6983},
		{"pairing code", func(c *Client) error { return c.VerifyPairingCode("12345678") },
			[]byte{0x00, 0x20, 0x00, 0x98}, 0x63C2},
		{"raw verify", func(c *Client) error {
			resp, err := c.Execute(command(0x00, 0x80, []byte("12345678")))
			if err != nil {
				return err
			}
			return resp.Err()
		}, []byte{0x00, 0x20, 0x00, 0x80}, 0x63C2},
		{"checked raw verify", func(c *Client) error {
			_, err := c.ExecuteChecked(command(0x00, 0x80, []byte("12345678")))
			return err
		}, []byte{0x00, 0x20, 0x00, 0x80}, 0x63C2},
		{"clear verification", func(c *Client) error {
			_, err := c.ExecuteChecked(command(0xFF, 0x80, nil))
			return err
		}, []byte{0x00, 0x20, 0xFF, 0x80}, 0x6983},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetResponse(tc.header[1], nil, tc.sw)
			err := tc.run(NewClient(card))
			requireNoCredentialRejection(t, err)
			requireCredentialStatus(t, err, tc.sw)
			requireCredentialHeaders(t, card.TransmittedCommands, tc.header)
		})
	}

	t.Run("empty verify", func(t *testing.T) {
		card := emulator.NewCard()
		client := NewClient(card)
		err := client.VerifyPIN("")
		requireNoCredentialRejection(t, err)
		if !errors.Is(err, ErrInvalidPINLength) {
			t.Fatalf("empty verify error = %v", err)
		}
		requireCredentialHeaders(t, card.TransmittedCommands)

		card.SetResponse(0x20, nil, 0x63C2)
		status, err := client.PINStatus(PINTypeCard)
		if err != nil || status.RetriesLeft != 2 {
			t.Fatalf("PIN status = %+v, err = %v", status, err)
		}
		if len(card.TransmittedCommands) != 1 || !bytes.Equal(card.TransmittedCommands[0], []byte{0x00, 0x20, 0x00, 0x80}) {
			t.Fatal("PIN status must use an empty VERIFY")
		}
	})
}

func TestVerifyPINPreservesTransportAndParsingErrors(t *testing.T) {
	status := iso7816.StatusError(0x63C2)
	transport := fmt.Errorf("test transport: %w", status)
	for _, tc := range []struct {
		name     string
		card     *stubCard
		want     error
		wantText string
		headers  [][]byte
	}{
		{"transport with status", &stubCard{err: transport}, transport, "piv: verify pin: " + transport.Error(),
			[][]byte{{0x00, 0x20, 0x00, 0x80}}},
		{"cancellation", &stubCard{err: context.Canceled}, context.Canceled, "piv: verify pin: context canceled",
			[][]byte{{0x00, 0x20, 0x00, 0x80}}},
		{"incomplete response", &stubCard{responses: [][]byte{{0x63}}}, nil, "piv: verify pin: iso7816: response too short (1 bytes)",
			[][]byte{{0x00, 0x20, 0x00, 0x80}}},
		{"incomplete continuation", &stubCard{responses: [][]byte{{0x61, 0x02}, {0x63}}}, nil, "piv: verify pin: iso7816: response too short (1 bytes)",
			[][]byte{{0x00, 0x20, 0x00, 0x80}, {0x00, 0xC0, 0x00, 0x00}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := NewClient(tc.card).VerifyPIN("123456")
			requireNoCredentialRejection(t, err)
			if err == nil || err.Error() != tc.wantText || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.wantText)
			}
			requireCredentialHeaders(t, tc.card.commands, tc.headers...)
		})
	}
}

func TestSecureMessagingCredentialRejection(t *testing.T) {
	card := &recordingCard{}
	channel := openTestChannel(card)
	status := []byte{0x99, 0x02, 0x63, 0xC2}
	mac, err := aesCMAC(channel.rmac, concatBytes(channel.rMCV[:], status))
	if err != nil {
		t.Fatal(err)
	}
	valid := emulator.BuildSuccessResponse(concatBytes(status, iso7816.EncodeTLV(0x8E, mac[:8])))
	tampered := append([]byte(nil), valid...)
	tampered[len(tampered)-3] ^= 1
	for _, tc := range []struct {
		name       string
		answer     []byte
		wantStatus bool
		wantText   string
	}{
		{"authenticated retry status", valid, true, "piv: verify pin: wrong PIN, 2 retries remaining: iso7816: status 63C2: unknown status"},
		{"outer retry status", []byte{0x63, 0xC2}, false, "piv: verify pin: piv: the card answered 63C2 outside secure messaging, which is not authenticated; the session has ended"},
		{"invalid MAC", tampered, false, "piv: verify pin: piv: the secure messaging response MAC does not verify"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &recordingCard{answer: tc.answer}
			err := NewClient(openTestChannel(card)).VerifyPIN("123456")
			if err == nil || err.Error() != tc.wantText {
				t.Fatalf("error = %v, want %q", err, tc.wantText)
			}
			var rejection *CredentialRejectedError
			if errors.As(err, &rejection) != tc.wantStatus {
				t.Fatalf("error = %v, want typed rejection: %t", err, tc.wantStatus)
			}
			if tc.wantStatus {
				requireCredentialStatus(t, err, 0x63C2)
				if rejection.Kind != CredentialPIN || rejection.Step != CredentialStepVerify ||
					rejection.RetriesLeft != 2 || rejection.Blocked {
					t.Fatalf("rejection fields = %+v", *rejection)
				}
			} else if sw, ok := iso7816.StatusWordFromError(err); ok {
				t.Fatalf("unverified status %04X in error chain", sw)
			}
			requireCredentialHeaders(t, card.commands, []byte{0x0C, 0x20, 0x00, 0x80})
		})
	}
}

func requireCredentialHeaders(t *testing.T, commands [][]byte, headers ...[]byte) {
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

func requireCredentialStatus(t *testing.T, err error, want uint16) {
	t.Helper()
	var status interface{ StatusWord() uint16 }
	if !errors.Is(err, iso7816.StatusError(want)) || !errors.As(err, &status) || status.StatusWord() != want {
		t.Fatalf("error = %v, want original status %04X", err, want)
	}
}

func requireNoCredentialRejection(t *testing.T, err error) {
	t.Helper()
	var rejection *CredentialRejectedError
	if errors.As(err, &rejection) {
		t.Fatalf("unexpected credential rejection: %v", err)
	}
}

func TestCredentialRejectedErrorWithoutCause(t *testing.T) {
	for _, rejection := range []*CredentialRejectedError{nil, {}} {
		if rejection.Error() != "piv: credential rejected" || rejection.Unwrap() != nil {
			t.Fatalf("error without cause: %v", rejection)
		}
	}
}
