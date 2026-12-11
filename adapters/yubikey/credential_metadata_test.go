package yubikey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestCredentialFactoryFlagWithValidMetadata(t *testing.T) {
	for _, reference := range []byte{byte(piv.PINTypeCard), byte(piv.PINTypePUK), byte(piv.SlotManagement)} {
		for _, tc := range []struct {
			name   string
			flag   []byte
			state  piv.DefaultState
			reason piv.DefaultReason
		}{
			{name: "changed", flag: []byte{5, 1, 0}, state: piv.DefaultChanged},
			{name: "factory", flag: []byte{5, 1, 1}, state: piv.DefaultFactory},
			{name: "missing", reason: piv.DefaultReasonTagMissing},
			{name: "empty", flag: []byte{5, 0}, reason: piv.DefaultReasonMalformed},
			{name: "out of range", flag: []byte{5, 1, 2}, reason: piv.DefaultReasonMalformed},
			{name: "multi-byte", flag: []byte{5, 2, 1, 0}, reason: piv.DefaultReasonMalformed},
			{name: "duplicate", flag: []byte{5, 1, 1, 5, 1, 1}, reason: piv.DefaultReasonMalformed},
		} {
			t.Run(fmt.Sprintf("%02X/%s", reference, tc.name), func(t *testing.T) {
				card := emulator.NewCard()
				required := []byte{6, 2, 3, 2}
				if reference == byte(piv.SlotManagement) {
					required = []byte{1, 1, piv.AlgAES192}
				}
				card.SetSuccessResponse(0xF7, append(required, tc.flag...))
				session := newSlotDescriptionSession(card)
				var messages []string
				session.Observer = adapters.ObserverFunc(func(event adapters.Event) {
					messages = append(messages, event.Message)
				})
				runtime := adapters.NewRuntime(session, NewAdapter())
				referenceDescription := fmt.Sprintf("PIN reference 0x%02X", reference)
				if reference == byte(piv.SlotManagement) {
					referenceDescription = "management key"
					got, err := admin.ReadManagementKeyStatus(runtime)
					want := adapters.ManagementKeyStatus{
						RetriesLeft: adapters.UnlimitedRetries, MaxRetries: adapters.UnlimitedRetries,
						DefaultState: tc.state, DefaultReason: tc.reason, Algorithm: piv.AlgAES192,
					}
					if err != nil || got != want {
						t.Fatalf("management key status = %+v, %v; want %+v", got, err, want)
					}
				} else {
					got, err := admin.ReadPINStatus(runtime, piv.PINType(reference))
					want := adapters.PINStatus{
						Type: piv.PINType(reference), RetriesLeft: 2, MaxRetries: 3,
						DefaultState: tc.state, DefaultReason: tc.reason,
					}
					if err != nil || got != want {
						t.Fatalf("PIN status = %+v, %v; want %+v", got, err, want)
					}
				}
				if tc.reason != piv.DefaultReasonNone {
					want := fmt.Sprintf("%s default state unavailable, reason=%d", referenceDescription, tc.reason)
					if !strings.Contains(strings.Join(messages, "\n"), want) {
						t.Fatalf("observer messages = %q, want %q", messages, want)
					}
				}
				if len(card.TransmittedCommands) != 1 || !bytes.Equal(card.TransmittedCommands[0], []byte{0, 0xF7, 0, reference}) {
					t.Fatalf("expected just GET METADATA for reference %02X, got %X", reference, card.TransmittedCommands)
				}
			})
		}
	}
}

func TestCredentialFactoryFlagDoesNotHideBrokenRequiredMetadata(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reference byte
		required  []byte
		wantError string
	}{
		{name: "missing counters", reference: 0x80, wantError: "retry metadata is missing"},
		{name: "empty counters", reference: 0x80, required: []byte{6, 0}, wantError: "retry metadata has length 0"},
		{name: "short counters", reference: 0x81, required: []byte{6, 1, 3}, wantError: "retry metadata has length 1"},
		{name: "long counters", reference: 0x80, required: []byte{6, 3, 3, 2, 0}, wantError: "retry metadata has length 3"},
		{name: "inconsistent counters", reference: 0x81, required: []byte{6, 2, 3, 5}, wantError: "remaining retries 5 exceed configured maximum 3"},
		{name: "duplicate counters", reference: 0x80, required: []byte{6, 2, 3, 3, 6, 2, 3, 2}, wantError: "duplicate metadata tag 0x06"},
		{name: "truncated TLV", reference: 0x81, required: []byte{6, 10, 3}, wantError: "parse metadata"},
		{name: "missing algorithm", reference: 0x9B, wantError: "incomplete management key metadata"},
		{name: "unsupported algorithm", reference: 0x9B, required: []byte{1, 1, piv.AlgECCP256}, wantError: "unknown management key algorithm"},
		{name: "duplicate algorithm", reference: 0x9B, required: []byte{1, 1, piv.Alg3DES, 1, 1, piv.AlgAES192}, wantError: "duplicate metadata tag 0x01"},
		{name: "invalid policy", reference: 0x9B, required: []byte{1, 1, piv.Alg3DES, 2, 1, 1}, wantError: "invalid management key policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xF7, append([]byte{5, 1, 1}, tc.required...))
			runtime := adapters.NewRuntime(newSlotDescriptionSession(card), NewAdapter())
			var err error
			if tc.reference == 0x9B {
				_, err = admin.ReadManagementKeyStatus(runtime)
			} else {
				_, err = admin.ReadPINStatus(runtime, piv.PINType(tc.reference))
			}
			if !errors.Is(err, piv.ErrMalformedPublicObject) || !strings.Contains(err.Error(), tc.wantError) || len(card.TransmittedCommands) != 1 {
				t.Fatalf("error=%v commands=%X, want %q from a single metadata read", err, card.TransmittedCommands, tc.wantError)
			}
		})
	}
}

func TestCredentialRetryMetadataSupportsTwoByteRange(t *testing.T) {
	for _, max := range []byte{0, 255} {
		card := emulator.NewCard()
		card.SetSuccessResponse(0xF7, []byte{6, 2, max, max})
		status, err := NewAdapter().PINStatus(newSlotDescriptionSession(card), piv.PINTypeCard)
		if err != nil || status.MaxRetries != int(max) || status.RetriesLeft != int(max) || status.Blocked != (max == 0) {
			t.Fatalf("retry counters %d/%d: status=%+v err=%v", max, max, status, err)
		}
	}
}

func TestCredentialMetadataContinuation(t *testing.T) {
	for _, reference := range []byte{0x80, 0x81, 0x9B} {
		for _, sw := range []uint16{iso7816.SwSuccess, iso7816.SwInsNotSupported, iso7816.SwClaNotSupported} {
			t.Run(fmt.Sprintf("%02X/%04X", reference, sw), func(t *testing.T) {
				card := emulator.NewCard()
				rest := []byte{1, 6, 2, 3, 1}
				if reference == 0x9B {
					rest = []byte{1, 1, 1, piv.Alg3DES}
				}
				card.SetResponse(0xF7, []byte{5, 1}, 0x6100|uint16(len(rest)))
				card.SetResponse(0xC0, rest, sw)
				runtime := adapters.NewRuntime(newSlotDescriptionSession(card), NewAdapter())
				var state piv.DefaultState
				var err error
				if reference == 0x9B {
					var status adapters.ManagementKeyStatus
					status, err = admin.ReadManagementKeyStatus(runtime)
					state = status.DefaultState
				} else {
					var status adapters.PINStatus
					status, err = admin.ReadPINStatus(runtime, piv.PINType(reference))
					state = status.DefaultState
				}
				if sw == iso7816.SwSuccess {
					if err != nil || state != piv.DefaultFactory {
						t.Fatalf("continued metadata state = %v, %v; want factory", state, err)
					}
				} else {
					if _, direct := piv.CommandResponseStatus(err); direct || !iso7816.IsStatus(err, sw) {
						t.Fatalf("continuation status should remain a read failure: %v", err)
					}
				}
				if len(card.TransmittedCommands) != 2 || card.TransmittedCommands[0][1] != 0xF7 || card.TransmittedCommands[1][1] != 0xC0 {
					t.Fatalf("expected F7 and GET RESPONSE only: %X", card.TransmittedCommands)
				}
			})
		}
	}
}

func TestCredentialMetadataCancellation(t *testing.T) {
	for _, reference := range []byte{0x80, 0x81, 0x9B} {
		card := emulator.NewCard()
		card.RegisterINSHandler(0xF7, func(_ *emulator.Card, _ []byte) ([]byte, error) {
			return nil, context.Canceled
		})
		runtime := adapters.NewRuntime(newSlotDescriptionSession(card), NewAdapter())
		var err error
		if reference == 0x9B {
			_, err = admin.ReadManagementKeyStatus(runtime)
		} else {
			_, err = admin.ReadPINStatus(runtime, piv.PINType(reference))
		}
		if !errors.Is(err, context.Canceled) || len(card.TransmittedCommands) != 1 {
			t.Fatalf("reference %02X should preserve cancellation without fallback: err=%v commands=%X", reference, err, card.TransmittedCommands)
		}
	}
}

func TestManagementKeyAlgorithmKeepsStrictMetadata(t *testing.T) {
	for _, flag := range [][]byte{{5, 1, 2}, {5, 1, 1, 5, 1, 1}} {
		card := emulator.NewCard()
		card.SetSuccessResponse(0xF7, append([]byte{1, 1, piv.AlgAES192}, flag...))
		if _, err := NewAdapter().ManagementKeyAlgorithm(newSlotDescriptionSession(card), make([]byte, 24)); !errors.Is(err, piv.ErrMalformedPublicObject) {
			t.Fatalf("algorithm selection accepted malformed tag %X: %v", flag, err)
		}
	}
	for _, sw := range []uint16{iso7816.SwInsNotSupported, iso7816.SwClaNotSupported} {
		card := emulator.NewCard()
		card.SetResponse(0xF7, nil, 0x6101)
		card.SetResponse(0xC0, nil, sw)
		if _, err := NewAdapter().ManagementKeyAlgorithm(newSlotDescriptionSession(card), make([]byte, 24)); !iso7816.IsStatus(err, sw) {
			t.Fatalf("algorithm selection ignored continuation failure %04X: %v", sw, err)
		}
	}
}
