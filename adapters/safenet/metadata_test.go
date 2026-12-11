package safenet

import (
	"bytes"
	"slices"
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
