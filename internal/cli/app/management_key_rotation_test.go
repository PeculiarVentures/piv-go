package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	testCurrentMGMKey = "112233445566778899aabbccddeeff00"
	testNextMGMKey    = "112233445566778899aabbccddeeff001122334455667788"
)

func TestMGMRotateRejectsInvalidPlansBeforeConfirmationOrWrite(t *testing.T) {
	for _, tc := range []struct {
		name         string
		reader       string
		currAlg      byte
		newAlg       byte
		requireTouch bool
		version      []byte
		code         string
		hint         string
	}{
		{name: "malformed current key", reader: "YubiKey Test", currAlg: piv.AlgAES192, newAlg: piv.AlgAES192, code: "usage-error"},
		{name: "new algorithm omitted", reader: "YubiKey Test", currAlg: piv.AlgAES128, code: "usage-error"},
		{name: "malformed SafeNet new key", reader: "SafeNet Fusion Test", currAlg: piv.AlgAES128, newAlg: piv.AlgAES128, code: "usage-error"},
		{name: "unsupported SafeNet algorithm", reader: "SafeNet Fusion Test", currAlg: piv.AlgAES128, newAlg: piv.AlgAES192,
			code: "unsupported-capability", hint: "use --new-alg aes128 with a 16-byte new key"},
		{name: "unsupported SafeNet touch", reader: "SafeNet Fusion Test", currAlg: piv.AlgAES128, newAlg: piv.AlgAES128, requireTouch: true,
			code: "unsupported-capability", hint: "piv info --sections capabilities"},
		{name: "unsupported YubiKey firmware", reader: "YubiKey Test", currAlg: piv.AlgAES128, newAlg: piv.AlgAES192, version: []byte{5, 4, 1},
			code: "unsupported-capability", hint: "--new-alg 3des with a 24-byte new key"},
		{name: "standard PIV", reader: "Standard Token", currAlg: piv.AlgAES128, newAlg: piv.AlgAES192,
			code: "unsupported-capability", hint: "piv info --sections capabilities"},
	} {
		for _, dryRun := range []bool{false, true} {
			mode := "execute"
			if dryRun {
				mode = "dry-run"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				card, service, opts := newCertificateMutationTestService(t, tc.reader)
				opts.NonInteractive = false
				opts.Trace = TraceAll
				newKey := testNextMGMKey
				if tc.requireTouch {
					newKey = testCurrentMGMKey
				}
				service.input = strings.NewReader(testCurrentMGMKey + "\n" + newKey + "\n")
				var confirmation bytes.Buffer
				service.planner = NewOperationPlanner(strings.NewReader("yes\n"), &confirmation)
				if tc.version != nil {
					card.SetSuccessResponse(0xFD, tc.version)
				}
				request := testMGMRotationRequest(opts)
				request.Algorithm, request.NewAlgorithm = tc.currAlg, tc.newAlg
				request.NewAlgorithmName = AlgorithmName(tc.newAlg)
				request.DryRun, request.RequireTouch = dryRun, tc.requireTouch

				response, err := service.MGMRotate(context.Background(), request)
				mapped := (&ErrorMapper{}).Map(err)
				if mapped == nil || mapped.Code != tc.code || response.Result != nil || confirmation.Len() > 0 {
					t.Fatalf("rotation result = %+v, error = %+v, confirmation = %t", response.Result, mapped, confirmation.Len() != 0)
				}
				if !strings.Contains(mapped.Hint, tc.hint) {
					t.Fatalf("hint = %q, want it to include %q", mapped.Hint, tc.hint)
				}
				if hasAPDU(card.Card, 0x87) || hasAPDU(card.Card, 0xFF) || hasAPDU(card.Card, 0xDB) ||
					hasAPDU(card.Card, 0xCB) || hasAPDU(card.Card, 0xF7) || hasAPDU(card.Card, 0xFD) != (tc.version != nil) {
					t.Fatal("invalid plan reached adapter I/O beyond its read-only version check")
				}
				if tc.newAlg != 0 && len(TraceLinesFromError(err)) == 0 {
					t.Fatal("preflight failure dropped the trace")
				}
			})
		}
	}
}

func TestMGMRotatePreservesStdinOrderAndRechecksVersionAfterConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		dryRun bool
		legacy bool
	}{
		{name: "dry-run", dryRun: true},
		{name: "modern"},
		{name: "legacy after confirmation", legacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, service, opts := newCertificateMutationTestService(t, "YubiKey Test")
			opts.NonInteractive = false
			card.SetSuccessResponse(0xFD, []byte{5, 4, 2})
			card.SetSuccessResponse(0xFF, nil)
			enqueueManagementAuthPair(card.Card, 2)
			service.input = strings.NewReader(testCurrentMGMKey + "\n" + testNextMGMKey + "\n")
			service.planner = NewOperationPlanner(mutationInput(func() string {
				requireCompletedPreflight(t, card)
				if tc.legacy {
					card.SetSuccessResponse(0xFD, []byte{5, 4, 1})
				}
				return "yes\n"
			}), io.Discard)
			request := testMGMRotationRequest(opts)
			request.DryRun = tc.dryRun

			response, err := service.MGMRotate(context.Background(), request)
			result, ok := response.Result.(MutationResult)
			if tc.legacy {
				if ok || !errors.Is(err, adapters.ErrManagementKeyChangeUnsupported) {
					t.Fatalf("expected in-transaction rejection, got %+v, %v", result, err)
				}
			} else if err != nil || !ok || result.Changed == tc.dryRun || result.DryRun != tc.dryRun {
				t.Fatalf("unexpected rotation result %+v, %v", result, err)
			}

			wantProbes, wantWrites, wantAuth := 2, 1, 4
			if tc.dryRun {
				wantProbes = 1
			}
			if tc.dryRun || tc.legacy {
				wantWrites, wantAuth = 0, 0
			}
			if countINS(card.TransmittedCommands, 0xFD) != wantProbes || countINS(card.TransmittedCommands, 0xFF) != wantWrites ||
				countINS(card.TransmittedCommands, 0x87) != wantAuth {
				t.Fatalf("wanted %d version reads, %d writes, and %d authentication APDUs", wantProbes, wantWrites, wantAuth)
			}
			card.requireClosed(t, wantProbes)
		})
	}
}

func TestMGMRotateMapsPartialFailureBeforeStatusOrTransport(t *testing.T) {
	transportErr := &pcsc.Error{Op: "transmit", Err: errors.New("test connection lost during write")}
	cleanupErr := &pcsc.Error{Op: "end transaction", Err: errors.New("test cleanup failure")}
	for _, tc := range []struct {
		name       string
		writeSW    uint16
		writeErr   error
		verifySW   uint16
		cleanupAt  int
		cause      error
		code       string
		message    string
		authWrites int
		keyWrites  int
	}{
		{name: "wrong current key", cause: iso7816.StatusError(iso7816.SwSecurityNotSatisfied), code: "authentication-failed", authWrites: 1},
		{name: "clean rejection", writeSW: iso7816.SwWrongData, code: "usage-error", authWrites: 2, keyWrites: 1},
		{name: "lost write response", writeErr: transportErr, cause: transportErr, code: "partial-failure", message: "may have changed", authWrites: 2, keyWrites: 1},
		{name: "verification rejected", writeSW: iso7816.SwSuccess, verifySW: iso7816.SwSecurityNotSatisfied, cause: iso7816.StatusError(iso7816.SwSecurityNotSatisfied),
			code: "partial-failure", message: "may have changed", authWrites: 4, keyWrites: 1},
		{name: "preflight cleanup", cleanupAt: 2, cause: cleanupErr, code: "transport-failure"},
		{name: "post-write cleanup", cleanupAt: 3, writeSW: iso7816.SwSuccess, verifySW: iso7816.SwSuccess, cause: cleanupErr,
			code: "partial-failure", message: "changed and was verified", authWrites: 4, keyWrites: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, service, opts := newCertificateMutationTestService(t, "YubiKey Test")
			opts.Trace = TraceOps
			card.SetSuccessResponse(0xFD, []byte{5, 7, 0})
			card.RegisterINSHandler(0xFF, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, tc.writeSW), tc.writeErr
			})
			if tc.authWrites == 1 {
				card.SetResponse(0x87, nil, iso7816.SwSecurityNotSatisfied)
			} else {
				enqueueManagementAuthPair(card.Card, 1)
			}
			if tc.verifySW != 0 {
				challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, make([]byte, 16)))
				card.EnqueueResponse(0x87, challenge, iso7816.SwSuccess)
				card.EnqueueResponse(0x87, nil, tc.verifySW)
			}
			if tc.cleanupAt != 0 {
				card.endErrAt, card.endErr = tc.cleanupAt, cleanupErr
			}
			service.input = strings.NewReader(testCurrentMGMKey + "\n" + testNextMGMKey + "\n")
			request := testMGMRotationRequest(opts)
			request.Yes = true
			response, err := service.MGMRotate(context.Background(), request)
			mapped := (&ErrorMapper{}).Map(err)
			if mapped == nil || mapped.Code != tc.code || !strings.Contains(mapped.Message, tc.message) ||
				tc.cause != nil && !errors.Is(mapped, tc.cause) || response.Result != nil || len(TraceLinesFromError(err)) == 0 {
				t.Fatalf("rotation response %+v, mapped error %+v (cause %v)", response.Result, mapped, err)
			}
			if countINS(card.TransmittedCommands, 0x87) != tc.authWrites || countINS(card.TransmittedCommands, 0xFF) != tc.keyWrites {
				t.Fatal("unexpected authentication or write attempt")
			}
		})
	}
}

func testMGMRotationRequest(opts GlobalOptions) MGMRotateRequest {
	return MGMRotateRequest{
		Global: opts, Algorithm: piv.AlgAES128, NewAlgorithm: piv.AlgAES192, NewAlgorithmName: "aes192",
		CurrentKey: SecretRequest{Label: "current key", ReadFromStdin: true},
		NewKey:     SecretRequest{Label: "new key", ReadFromStdin: true},
	}
}
