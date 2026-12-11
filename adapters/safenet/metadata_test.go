package safenet

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetCredentialStatusSelectsAdminOnChannelError(t *testing.T) {
	pivSelect := []byte{0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00}
	adminSelect := []byte{0x01, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00}
	for _, test := range []struct {
		name    string
		tag     [2]byte
		pinType piv.PINType
		limit   byte
	}{
		{name: "PIN", tag: [2]byte{0x81, 0x80}, pinType: piv.PINTypeCard, limit: 5},
		{name: "PUK", tag: [2]byte{0x81, 0x81}, pinType: piv.PINTypePUK, limit: 5},
		{name: "MGM", tag: [2]byte{0x84, 0x0B}, limit: 16},
	} {
		t.Run(test.name, func(t *testing.T) {
			getData := []byte{0x81, 0xCB, 0x3F, 0xFF, 0x05, 0x4D, 0x03, 0xFF, test.tag[0], test.tag[1], 0x00}
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			adminSelected := false
			card.RegisterPrefixHandler(adminSelect, func(card *emulator.Card, _ []byte) ([]byte, error) {
				if !card.InTransaction {
					t.Fatal("SafeNet Admin selection ran outside the reader transaction")
				}
				adminSelected = true
				return emulator.BuildSuccessResponse(nil), nil
			})
			card.RegisterPrefixHandler(getData, func(card *emulator.Card, _ []byte) ([]byte, error) {
				if !card.InTransaction {
					t.Fatal("credential metadata read ran outside the reader transaction")
				}
				if !adminSelected {
					return emulator.BuildResponse(nil, iso7816.SwLogicalChannelNotSupported), nil
				}
				return emulator.BuildSuccessResponse([]byte{0x9A, 0x01, test.limit, 0x9B, 0x01, test.limit - 1}), nil
			})

			session := adapters.NewSession(piv.NewClient(card))
			adapter := NewAdapter()
			wantCommands := [][]byte{getData, adminSelect, getData}
			var maximum, remaining int
			var err error
			if test.pinType != 0 {
				var status adapters.PINStatus
				status, err = adapter.PINStatus(session, test.pinType)
				maximum, remaining = status.MaxRetries, status.RetriesLeft
				if status.DefaultState != piv.DefaultUnknown || status.DefaultReason != piv.DefaultReasonNone {
					t.Fatalf("SafeNet status inferred a factory observation: %+v", status)
				}
			} else {
				var status adapters.ManagementKeyStatus
				status, err = adapter.ManagementKeyStatus(session)
				maximum, remaining = status.MaxRetries, status.RetriesLeft
				if status.DefaultState != piv.DefaultUnknown || status.DefaultReason != piv.DefaultReasonNone || status.Algorithm != 0 {
					t.Fatalf("SafeNet management key status inferred factory state or algorithm: %+v", status)
				}
				wantCommands = append([][]byte{pivSelect}, wantCommands...)
			}
			if err != nil || maximum != int(test.limit) || remaining != int(test.limit)-1 {
				t.Fatalf("retry status = %d of %d, err = %v", remaining, maximum, err)
			}
			if !slices.EqualFunc(card.TransmittedCommands, wantCommands, bytes.Equal) {
				t.Fatalf("commands = % X, want % X", card.TransmittedCommands, wantCommands)
			}
			if card.InTransaction {
				t.Fatal("reader transaction is still active after the retry")
			}
		})
	}
}

func TestSafeNetManagementRetryCounts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		data      []byte
		want      adapters.ManagementKeyStatus
		wantError string
	}{
		{name: "missing", want: adapters.ManagementKeyStatus{MaxRetries: adapters.UnknownRetries, RetriesLeft: adapters.UnknownRetries}},
		{name: "zero remaining", data: []byte{0x9B, 1, 0}, want: adapters.ManagementKeyStatus{MaxRetries: adapters.UnknownRetries, Blocked: true}},
		{name: "valid multibyte", data: []byte{0x9A, 2, 1, 0, 0x9B, 2, 0, 255}, want: adapters.ManagementKeyStatus{MaxRetries: 256, RetriesLeft: 255}},
		{name: "empty maximum", data: []byte{0x9A, 0}, wantError: "9A has length 0"},
		{name: "empty remaining", data: []byte{0x9B, 0}, wantError: "9B has length 0"},
		{name: "oversized value", data: iso7816.EncodeTLV(0x9B, make([]byte, 9)), wantError: "9B has length 9"},
		{name: "int overflow", data: iso7816.EncodeTLV(0x9A, bytes.Repeat([]byte{0xFF}, 8)), wantError: "9A exceeds the range of int"},
		{name: "inconsistent", data: []byte{0x9A, 1, 3, 0x9B, 1, 5}, wantError: "remaining retries 5 exceed configured maximum 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.SetSuccessResponse(0xCB, iso7816.EncodeTLV(0xE2, tc.data))
			got, err := NewAdapter().ManagementKeyStatus(adapters.NewSession(piv.NewClient(card)))
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) || got != (adapters.ManagementKeyStatus{}) {
					t.Fatalf("status = %+v, err = %v, want error containing %q", got, err, tc.wantError)
				}
			} else if err != nil || got != tc.want {
				t.Fatalf("status = %+v, err = %v, want %+v", got, err, tc.want)
			}
			if len(card.TransmittedCommands) != 2 {
				t.Fatalf("commands = %X, want SELECT and credential metadata", card.TransmittedCommands)
			}
		})
	}
}
