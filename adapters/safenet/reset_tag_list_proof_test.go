package safenet

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetResetRequiresAttestedContainerLists(t *testing.T) {
	const generationTag uint = 0xFF900A
	endFailure := errors.New("end container reset")
	for _, list := range []struct {
		name     string
		selector byte
		tag      uint
		writes   int
	}{
		{"DF35", 0x35, generationTag, 2},
		{"DF34", 0x34, safeNetAuthenticationMirrorTag, 1},
	} {
		for _, tc := range []struct {
			name                           string
			empty, continued               bool
			opaqueList, opaqueContinuation bool
			cleanEnd                       bool
			want                           piv.Outcome
		}{
			{name: "attested empty list", empty: true, want: piv.Applied},
			{name: "opaque empty list", empty: true, opaqueList: true, want: piv.Unknown},
			{name: "opaque list with successful end", empty: true, opaqueList: true, cleanEnd: true},
			{name: "attested continued list", continued: true, want: piv.Applied},
			{name: "opaque continuation", continued: true, opaqueContinuation: true, want: piv.Unknown},
		} {
			t.Run(list.name+"/"+tc.name, func(t *testing.T) {
				card, session := newResetTokenTestSession()
				// Falling back to the same success for metadata probes keeps
				// later replies independent of which containers are listed.
				card.ResponseQueues[0xCB] = nil
				card.SetSuccessResponse(0xCB, nil)
				payload := iso7816.EncodeTag(list.tag)
				direct := true
				var listReads []byte
				var writes, continuations int
				transport := &mutationFaultCard{Card: card, direct: func() bool { return direct }}
				if !tc.cleanEnd {
					transport.endErr = endFailure
				}
				transport.intercept = func(raw []byte) ([]byte, error, bool) {
					direct = true
					switch {
					case bytes.HasPrefix(raw, []byte{0x81, 0xCB, 0xDF}) && (raw[3] == 0x34 || raw[3] == 0x35):
						listReads = append(listReads, raw[3])
						if raw[3] != list.selector {
							tag := generationTag
							if raw[3] == 0x34 {
								tag = safeNetAuthenticationMirrorTag
							}
							return emulator.BuildSuccessResponse(iso7816.EncodeTag(tag)), nil, true
						}
						direct = !tc.opaqueList
						if tc.empty {
							return emulator.BuildSuccessResponse(nil), nil, true
						}
						if tc.continued {
							return emulator.BuildResponse(payload[:1], 0x6102), nil, true
						}
						return emulator.BuildSuccessResponse(payload), nil, true
					case raw[1] == 0xC0 && tc.continued:
						continuations++
						direct = !tc.opaqueContinuation
						return emulator.BuildSuccessResponse(payload[1:]), nil, true
					case isPutDataCommand(raw):
						tag, _, err := decodeSafeNetPutDataCommand(raw)
						if err != nil {
							t.Fatal(err)
						}
						if tag == list.tag {
							writes++
						}
					}
					return nil, nil, false
				}
				session.Client = piv.NewClient(transport)
				err := NewAdapter().ResetToken(session, adapters.ResetTokenParams{PUK: defaultPUK})
				wantWrites := list.writes
				if tc.empty {
					wantWrites = 0
				}
				if !bytes.Equal(listReads, []byte{0x35, 0x34}) || writes != wantWrites ||
					continuations > 1 || (continuations == 1) != tc.continued {
					t.Fatalf("lists=%X, writes=%d (want %d), continuations=%d, err=%v", listReads, writes, wantWrites, continuations, err)
				}
				if tc.cleanEnd {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				result := requireSafeNetOutcome(t, err, piv.OperationReset, "end", tc.want)
				var end *piv.TransactionEndError
				if !errors.Is(result, endFailure) || !errors.As(result, &end) || !end.CallbackSucceeded {
					t.Fatalf("expected successful callback and failed End: %v", result)
				}
			})
		}
	}
}
