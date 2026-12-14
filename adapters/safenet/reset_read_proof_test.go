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

func TestSafeNetResetRequiresAttestedCHUIDFallback(t *testing.T) {
	endErr := errors.New("end reset")
	absent := emulator.BuildResponse(nil, iso7816.SwFileNotFound)
	empty := emulator.BuildSuccessResponse([]byte{0x53, 0x00})
	fragment := emulator.BuildResponse([]byte{0x53}, 0x6101)
	for _, tc := range []struct {
		name           string
		opaqueBoundary string
		primary        []byte
		alias          []byte
		wantPrimary    bool
		wantAlias      bool
		applied        bool
	}{
		{name: "opaque rejected write", opaqueBoundary: "write", primary: absent, alias: absent},
		{name: "opaque primary absence", opaqueBoundary: "primary", primary: absent, alias: absent, wantPrimary: true},
		{name: "opaque primary empty", opaqueBoundary: "primary", primary: empty, alias: absent, wantPrimary: true},
		{name: "opaque alias absence", opaqueBoundary: "alias", primary: absent, alias: absent, wantPrimary: true, wantAlias: true},
		{name: "opaque alias empty", opaqueBoundary: "alias", primary: absent, alias: empty, wantPrimary: true, wantAlias: true},
		{name: "opaque continuation", opaqueBoundary: "continuation", primary: fragment, alias: absent, wantPrimary: true},
		{name: "attested complete read", primary: fragment, alias: empty, wantPrimary: true, wantAlias: true, applied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, session := newResetTokenTestSession()
			originalKey := append([]byte(nil), session.ManagementKey...)
			var rejected, primary, alias, restoringCredentials bool
			direct := true
			transport := &mutationFaultCard{Card: card, endErr: endErr, direct: func() bool { return direct }}
			transport.intercept = func(raw []byte) ([]byte, error, bool) {
				direct = true
				if isPutDataCommand(raw) {
					tag, _, _ := decodeSafeNetPutDataCommand(raw)
					if tag == piv.ObjectCHUID {
						rejected = true
						direct = tc.opaqueBoundary != "write"
						return absent, nil, true
					}
				}
				switch {
				case isReadObject(raw, piv.ObjectCHUID):
					primary = true
					direct = tc.opaqueBoundary != "primary"
					return tc.primary, nil, true
				case isReadObject(raw, safeNetCHUIDAlias):
					alias = true
					direct = tc.opaqueBoundary != "alias"
					return tc.alias, nil, true
				case raw[1] == 0xC0:
					direct = tc.opaqueBoundary != "continuation"
					return emulator.BuildSuccessResponse([]byte{0x00}), nil, true
				case raw[1] == 0x2C || raw[1] == 0x24:
					restoringCredentials = true
				}
				return nil, nil, false
			}
			session.Client = piv.NewClient(transport)
			err := NewAdapter().ResetToken(session, adapters.ResetTokenParams{PUK: defaultPUK})
			outcome, stage, key := piv.Unknown, "verify cleared object", originalKey
			if tc.opaqueBoundary == "write" {
				stage = "clear PIV data object"
			}
			if tc.applied {
				outcome, stage, key = piv.Applied, "end", defaultManagementKey
			}
			requireSafeNetOutcome(t, err, piv.OperationReset, stage, outcome)
			if !rejected || primary != tc.wantPrimary || alias != tc.wantAlias || restoringCredentials != tc.applied ||
				!bytes.Equal(session.ManagementKey, key) || !errors.Is(err, endErr) ||
				(!tc.applied && !errors.Is(err, iso7816.StatusError(iso7816.SwFileNotFound))) {
				t.Fatalf("rejected=%t primary=%t alias=%t restored=%t error=%v", rejected, primary, alias, restoringCredentials, err)
			}
		})
	}
}
