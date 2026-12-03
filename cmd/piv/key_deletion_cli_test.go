package main

import (
	"bytes"
	"crypto/elliptic"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetDeletionCLIReportsVendorReset(t *testing.T) {
	const reader = "SafeNet eToken Fusion"
	const env = "PIV_TEST_CLI_SLOT_DELETION_MGM"
	t.Setenv(env, "01020304050607080102030405060708")
	for _, tc := range []struct {
		name   string
		args   []string
		dryRun bool
		json   bool
	}{
		{"delete preview", []string{"key", "delete", "9c", "--dry-run", "--json"}, true, true},
		{"delete apply", []string{"key", "delete", "9c", "--yes", "--json", "--allow-replacement"}, false, true},
		{"reset apply", []string{"setup", "reset-slot", "9c", "--yes"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := safenet.NewDeleteKeyEmulatorCard()
			targets := app.NewTargetResolver(fakeCardContextFactory{
				builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
			}, nil, bytes.NewReader(nil), io.Discard)
			cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
			args := append(tc.args, "--reader", reader, "--non-interactive", "--mgm-env", env)
			if err := executeCLI(cli, args...); err != nil {
				t.Fatalf("deletion CLI: %v, stdout = %q, stderr = %q", err, stdout, stderr)
			}
			if !tc.json {
				if stdout.Len() != 0 || !strings.Contains(stderr.String(), "slot key and public objects cleared by vendor reset") {
					t.Fatalf("stdout = %q, stderr = %q", stdout, stderr)
				}
				return
			}
			var envelope commandEnvelope
			if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			var result app.MutationResult
			if err := json.Unmarshal(envelope.Result, &result); err != nil {
				t.Fatal(err)
			}
			if tc.dryRun {
				if result.Changed || result.DeletionPlan == nil || result.DeletionPlan.Slot != piv.SlotSignature || result.DeletionPlan.Strategy != adapters.KeyDeletionVendorReset {
					t.Fatalf("preview = %+v", result)
				}
			} else if !result.Changed || result.Deletion == nil || result.Deletion.Outcome != adapters.KeyDeletionPhysical ||
				result.Deletion.Strategy != adapters.KeyDeletionVendorReset || result.Deletion.PrivateKeyState != adapters.SlotStateAbsent {
				t.Fatalf("result = %+v", result)
			}
		})
	}
}

func TestYubiKeyReplacementDeletionCLI(t *testing.T) {
	const reader = "YubiKey Replacement Test"
	const env = "PIV_TEST_CLI_REPLACEMENT_MGM"
	t.Setenv(env, "01020304050607080102030405060708")

	for _, tc := range []struct {
		name              string
		metadata          bool
		observable        bool
		markerUnavailable bool
		outcome           adapters.KeyDeletionOutcome
	}{
		{name: "metadata", metadata: true, observable: true, outcome: adapters.KeyDeletionLogical},
		{name: "metadata without a public key", metadata: true},
		{name: "unobservable", outcome: adapters.KeyDeletionReplaced},
		{name: "marker storage unavailable", metadata: true, observable: true, markerUnavailable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const slot = piv.SlotCardAuth
			card := newReadyCard().(*emulator.Card)
			card.SetResponse(0xF6, nil, iso7816.SwInsNotSupported)
			card.SetSuccessResponse(0xF8, []byte{0, 0, 0, 42})
			curve := elliptic.P256()
			x, y := curve.ScalarBaseMult([]byte{1})
			point := internalutil.MustEncodeUncompressedPoint(curve, x, y)
			generated := false
			card.RegisterINSHandler(0xF7, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				if !tc.metadata {
					return emulator.BuildResponse(nil, iso7816.SwInsNotSupported), nil
				}
				fields := append(iso7816.EncodeTLV(0x01, []byte{piv.AlgECCP256}), iso7816.EncodeTLV(0x02, []byte{2, 1})...)
				if tc.observable {
					fields = append(fields, iso7816.EncodeTLV(0x04, iso7816.EncodeTLV(0x86, point))...)
				}
				return emulator.BuildSuccessResponse(fields), nil
			})
			selector := iso7816.EncodeTLV(0x5C, []byte{0x5F, 0xFF, byte(slot)})
			var data []byte
			card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				command, err := iso7816.ParseCommand(raw)
				if err != nil {
					t.Fatal(err)
				}
				if tc.markerUnavailable && bytes.Equal(command.Data, selector) {
					return emulator.BuildResponse(nil, iso7816.SwWrongData), nil
				}
				if data == nil || !bytes.Equal(command.Data, selector) {
					return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
				}
				return emulator.BuildSuccessResponse(data), nil
			})
			card.RegisterINSHandler(0xDB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				command, err := iso7816.ParseCommand(raw)
				if err != nil || !bytes.HasPrefix(command.Data, selector) {
					t.Fatalf("unexpected replacement PUT DATA: %X, %v", raw, err)
				}
				data = command.Data[len(selector):]
				return emulator.BuildSuccessResponse(nil), nil
			})
			card.RegisterINSHandler(0x47, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				if raw[3] != byte(slot) {
					t.Fatalf("replacement addressed wrong slot: %X", raw)
				}
				x, y := curve.ScalarBaseMult([]byte{2})
				generated = true
				point = internalutil.MustEncodeUncompressedPoint(curve, x, y)
				return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point))), nil
			})
			targets := app.NewTargetResolver(fakeCardContextFactory{
				builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
			}, nil, bytes.NewReader(nil), io.Discard)
			execute := func(flags ...string) (app.MutationResult, string, error) {
				t.Helper()
				card.TransmittedCommands = nil
				cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
				args := append([]string{"key", "delete", "9e", "--reader", reader, "--non-interactive", "--json"}, flags...)
				err := executeCLI(cli, args...)
				var result app.MutationResult
				if err == nil {
					var envelope commandEnvelope
					if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
						t.Fatalf("invalid stdout JSON %q: %v", stdout, err)
					}
					if err := json.Unmarshal(envelope.Result, &result); err != nil {
						t.Fatal(err)
					}
				} else {
					return result, stdout.String() + stderr.String(), err
				}
				return result, stderr.String(), err
			}
			requireReadOnly := func() {
				t.Helper()
				for _, raw := range card.TransmittedCommands {
					switch raw[1] {
					case 0x20, 0x47, 0x87, 0xDB, 0xF6:
						t.Fatalf("read-only operation sent APDU %X", raw)
					}
				}
			}

			challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, []byte("0123456789abcdef")))
			enqueueAuth := func() {
				card.EnqueueResponse(0x87, challenge, iso7816.SwSuccess)
				card.EnqueueResponse(0x87, nil, iso7816.SwSuccess)
			}
			enqueueAuth()
			if _, stderr, err := execute("--yes", "--mgm-env", env); err == nil ||
				!strings.Contains(stderr, "MOVE KEY is not supported") {
				t.Fatalf("default deletion = %v, stderr=%q", err, stderr)
			}
			var sawMove bool
			for _, raw := range card.TransmittedCommands {
				switch raw[1] {
				case 0xF6:
					sawMove = true
				case 0x47, 0xDB:
					t.Fatalf("default deletion attempted replacement or cleanup: %X", raw)
				}
			}
			if !sawMove {
				t.Fatal("default deletion did not attempt MOVE KEY")
			}
			missingPublicKey := tc.metadata && !tc.observable
			wantStrategy := adapters.KeyDeletionNativeOrReplacement
			if missingPublicKey {
				wantStrategy = adapters.KeyDeletionNative
			}
			result, stderr, err := execute("--allow-replacement", "--dry-run")
			if err != nil || result.Changed || !result.DryRun || result.DeletionPlan == nil || result.DeletionPlan.Slot != slot ||
				result.DeletionPlan.Strategy != wantStrategy || result.DeletionPlan.Replacement == nil ||
				result.DeletionPlan.Replacement.IdentityObservable != tc.observable || result.Plan == nil ||
				result.DeletionPlan.Replacement.MarkerStorageUnavailable != tc.markerUnavailable {
				t.Fatalf("preview = %+v, %v, stderr=%q", result, err, stderr)
			}
			effects := strings.Join(result.Plan.Effects, " ")
			notes := strings.Join(result.Plan.Notes, " ")
			warns := strings.Contains(notes, "may create a key in an empty slot")
			if warns == tc.metadata {
				t.Fatalf("preview has unexpected occupancy warning: %v", result.Plan.Notes)
			}
			requireReadOnly()
			if tc.markerUnavailable || missingPublicKey {
				wantNote, wantError := "standalone storage is unavailable", "marker storage is unavailable"
				if missingPublicKey {
					wantNote, wantError = "GET METADATA omitted this slot's public key", "metadata omitted its public key"
				}
				if !strings.Contains(notes, wantNote) || !strings.Contains(effects, "try MOVE KEY") || strings.Contains(effects, "generate") {
					t.Fatalf("preview overstates replacement eligibility: effects=%s, notes=%s", effects, notes)
				}
				enqueueAuth()
				if _, output, err := execute("--allow-replacement", "--yes", "--mgm-env", env); err == nil ||
					!strings.Contains(output, "unsupported-capability") || !strings.Contains(output, wantError) || generated {
					t.Fatalf("blocked fallback = %v, output=%q", err, output)
				}
				card.SetSuccessResponse(0xF6, nil)
				enqueueAuth()
				result, stderr, err = execute("--allow-replacement", "--yes", "--mgm-env", env)
				if err != nil || result.Deletion == nil || result.Deletion.Outcome != adapters.KeyDeletionPhysical || generated {
					t.Fatalf("native deletion with unavailable replacement = %+v, %v, stderr=%q", result, err, stderr)
				}
				return
			}
			if !strings.Contains(effects, "try MOVE KEY, or generate a P-256 replacement") {
				t.Fatalf("conditional plan effects: %s", effects)
			}
			if !tc.metadata {
				card.TransmittedCommands = nil
				cli, _, output := newTestCLI(t, targets, bytes.NewReader([]byte("n\n")))
				err := executeCLI(cli, "key", "delete", "9e", "--reader", reader,
					"--allow-replacement", "--mgm-env", env)
				warning := strings.Index(output.String(), "may create a key in an empty slot")
				prompt := strings.Index(output.String(), "Proceed with delete key")
				if err == nil || warning < 0 || prompt <= warning {
					t.Fatalf("interactive cancellation = %v, diagnostics=%q", err, output)
				}
				requireReadOnly()
			}
			if _, _, err := execute("--allow-replacement", "--mgm-env", env); err == nil {
				t.Fatal("noninteractive replacement bypassed confirmation")
			}
			requireReadOnly()
			enqueueAuth()
			result, stderr, err = execute("--allow-replacement", "--yes", "--mgm-env", env)
			if err != nil || !result.Changed || result.Deletion == nil || result.Deletion.Outcome != tc.outcome ||
				result.Deletion.PrivateKeyState != adapters.SlotStatePresent {
				t.Fatalf("replacement = %+v, %v, stderr=%q", result, err, stderr)
			}
			sawMove = false
			var generations int
			for _, raw := range card.TransmittedCommands {
				switch raw[1] {
				case 0xF6:
					sawMove = true
				case 0x47:
					if !sawMove {
						t.Fatal("replacement generation preceded MOVE KEY")
					}
					generations++
				case 0x20:
					t.Fatalf("replacement sent unrelated operation %X", raw)
				}
			}
			if generations != 1 || !sawMove {
				t.Fatalf("replacement generation count = %d, moved=%t", generations, sawMove)
			}

			if tc.metadata {
				result, stderr, err = execute("--allow-replacement", "--yes")
				if err != nil || result.Changed || result.Deletion == nil || result.Deletion.Outcome != adapters.KeyDeletionAlreadyLogical {
					t.Fatalf("repeat = %+v, %v, stderr=%q", result, err, stderr)
				}
				requireReadOnly()
			} else {
				enqueueAuth()
				result, stderr, err = execute("--allow-replacement", "--yes", "--mgm-env", env)
				if err != nil || !result.Changed || result.Deletion == nil || result.Deletion.Outcome != adapters.KeyDeletionReplaced || data != nil {
					t.Fatalf("repeat without metadata = %+v, %v, stderr=%q", result, err, stderr)
				}
			}
		})
	}
}
