package safenet

import (
	"bytes"
	"errors"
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

func TestSafeNetCredentialRetryFieldsAreUnambiguous(t *testing.T) {
	for _, tc := range []struct {
		name      string
		data      []byte
		wantError string
	}{
		{
			name:      "duplicate remaining",
			data:      []byte{0x9A, 1, 3, 0x9B, 1, 1, 0x9B, 1, 0},
			wantError: "duplicate credential retry counter 9B",
		},
		{
			name:      "duplicate maximum inside template",
			data:      []byte{0xE2, 6, 0x9A, 1, 3, 0x9A, 1, 5},
			wantError: "duplicate credential retry counter 9A",
		},
		{
			name:      "duplicate remaining across levels",
			data:      []byte{0x9B, 1, 1, 0xE2, 5, 0xA0, 3, 0x9B, 1, 0},
			wantError: "duplicate credential retry counter 9B",
		},
		{name: "opaque top-level value", data: []byte{0x8C, 3, 0x9B, 1, 0}},
		{name: "opaque template value", data: []byte{0xE2, 7, 0xA0, 5, 0x8C, 3, 0x9B, 1, 0}},
	} {
		for _, credential := range []struct {
			name string
			ref  piv.PINType
		}{
			{name: "PIN", ref: piv.PINTypeCard},
			{name: "PUK", ref: piv.PINTypePUK},
			{name: "management key"},
		} {
			t.Run(tc.name+"/"+credential.name, func(t *testing.T) {
				card := emulator.NewCard()
				card.SetSuccessResponse(0xA4, nil)
				card.SetSuccessResponse(0xCB, tc.data)
				card.SetResponse(0x20, nil, 0x63C2)
				session := adapters.NewSession(piv.NewClient(card))
				adapter := NewAdapter()
				wantRetries := adapters.UnknownRetries
				wantCommands := 2
				var retries, maximum int
				var blocked bool
				var err error
				if credential.ref == 0 {
					status, statusErr := adapter.ManagementKeyStatus(session)
					retries, maximum, blocked, err = status.RetriesLeft, status.MaxRetries, status.Blocked, statusErr
				} else {
					status, statusErr := adapter.PINStatus(session, credential.ref)
					retries, maximum, blocked, err = status.RetriesLeft, status.MaxRetries, status.Blocked, statusErr
					wantRetries = 2
					if tc.wantError != "" {
						wantCommands = 1
					}
				}
				if tc.wantError != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantError) {
						t.Fatalf("status error = %v, want error containing %q", err, tc.wantError)
					}
				} else if err != nil || retries != wantRetries || maximum != adapters.UnknownRetries || blocked {
					t.Fatalf("status retries = %d of %d, blocked = %t, error = %v", retries, maximum, blocked, err)
				}
				if len(card.TransmittedCommands) != wantCommands {
					t.Fatalf("commands = %X, want %d APDUs", card.TransmittedCommands, wantCommands)
				}
			})
		}
	}
}

func TestSafeNetMetadataProbeOnlyToleratesDirectAbsence(t *testing.T) {
	missing := iso7816.StatusError(iso7816.SwFileNotFound)
	transport := errors.New("metadata transport failed")
	for _, tc := range []struct {
		name    string
		initial uint16
		cause   error
	}{
		{name: "direct", initial: iso7816.SwFileNotFound},
		{name: "continuation", initial: 0x6101, cause: missing},
		{name: "transport", cause: errors.Join(transport, missing)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			if tc.initial == 0 {
				card.RegisterINSHandler(0xCB, func(_ *emulator.Card, _ []byte) ([]byte, error) { return nil, tc.cause })
			} else {
				card.SetResponse(0xCB, nil, tc.initial)
			}
			card.SetResponse(0xC0, nil, iso7816.SwFileNotFound)
			err := readMetadataTag(piv.NewClient(card), 0xFF8180)
			if !errors.Is(err, tc.cause) {
				t.Fatalf("metadata probe error = %v, want %v", err, tc.cause)
			}
		})
	}
}
