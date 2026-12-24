package main

import (
	"bytes"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetRetiredSlotShowCLI(t *testing.T) {
	device := newFusionTestDevice(t, func(image *catalog.ImageSpec) {
		image.FusionGeneration = map[uint]catalog.FusionGenerationState{0xff9010: {PrivatePresent: true}}
	})
	occupied := showFusionSlot(t, device, "82")
	if occupied.FusionContainerState != adapters.SlotStatePresent || occupied.KeyState != adapters.SlotStateUnknown ||
		occupied.KeyPresent || occupied.CertPresent || occupied.PublicKeySource != "" {
		t.Fatalf("occupied container without a public object = %+v", occupied)
	}
	empty := showFusionSlot(t, device, "83")
	if empty.FusionContainerState != adapters.SlotStateAbsent || empty.KeyState != adapters.SlotStateUnknown {
		t.Fatalf("empty container = %+v", empty)
	}
	if err := device.InjectFault(sim.Fault{Class: sim.CommandMetadata, Occurrence: 1, Point: sim.FaultRejectBefore}); err != nil {
		t.Fatal(err)
	}
	unknown := showFusionSlot(t, device, "82")
	if unknown.FusionContainerState != adapters.SlotStateUnknown || unknown.KeyState != adapters.SlotStateUnknown || unknown.FusionContainerError == "" {
		t.Fatalf("unreadable container = %+v", unknown)
	}
	assertFusionImportCommands(t, device.Events(), 0, false)

	cli, stdout, _, _ := fusionImportTestCLI(t, device, "", nil)
	if err := executeCLI(cli, "slot", "show", "82"); err != nil || !strings.Contains(stdout.String(), "Fusion container state  present") || strings.Contains(stdout.String(), "Fusion container error") {
		t.Fatalf("text slot details = %q, %v", stdout, err)
	}
	cli, stdout, _, _ = fusionImportTestCLI(t, device, "", nil)
	if err := executeCLI(cli, "slot", "list", "--json"); err != nil || strings.Contains(stdout.String(), "fusion_container_") {
		t.Fatalf("slot list response = %s, %v", stdout, err)
	}
}

func TestSafeNetFusionSlotShowDiagnostics(t *testing.T) {
	const secret = "synthetic-credential-do-not-print"
	const reader = "SafeNet eToken Fusion"
	certificate, ok := catalog.Builtin().Artifact("certificate-synthetic@1")
	if !ok {
		t.Fatal("missing synthetic certificate")
	}
	certObject := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, certificate.Data))
	wrongReference := []byte{0x83, 1, 0x83, 0x8A, 1, 3, 0x80, 1, 0xFF, 0x9D, 1, 0}
	const communicationError = "Card communication failed while reading Fusion slot metadata"
	for _, tc := range []struct {
		name, version, want string
		metadata            []byte
		status              uint16
		transport           error
	}{
		{name: "unsupported version", version: "v4.01", want: "SafeNet admin applet version is unsupported or unverified (expected v4.00)"},
		{name: "invalid metadata", version: "v4.00", metadata: []byte{0x83, 0x01}, status: iso7816.SwSuccess, want: "Invalid or unexpected Fusion slot metadata"},
		{name: "wrong reference", version: "v4.00", metadata: wrongReference, status: iso7816.SwSuccess, want: "Fusion slot metadata has the wrong key reference"},
		{name: "security status", version: "v4.00", status: iso7816.SwSecurityNotSatisfied, want: "Fusion slot metadata unavailable (card status 6982)"},
		{name: "missing metadata", version: "v4.00", status: iso7816.SwReferencedDataNotFound, want: "Fusion slot metadata unavailable (card status 6A88)"},
		{name: "transport error wrapping a status", version: "v4.00", transport: fmt.Errorf("%s: %w", secret, iso7816.StatusError(iso7816.SwSecurityNotSatisfied)), want: communicationError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, jsonOutput := range []bool{false, true} {
				card := newReadyCard().(*emulator.Card)
				card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
				card.RegisterPrefixHandler([]byte{0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x0D}, func(*emulator.Card, []byte) ([]byte, error) {
					return emulator.BuildSuccessResponse(certObject), nil
				})
				card.RegisterPrefixHandler([]byte{0x81, 0xCB, 0xDF, 0x30}, func(*emulator.Card, []byte) ([]byte, error) {
					return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0xDF30, []byte(tc.version))), nil
				})
				card.RegisterPrefixHandler([]byte{0x81, 0xCB, 0x3F, 0xFF}, func(*emulator.Card, []byte) ([]byte, error) {
					if tc.transport != nil {
						return nil, tc.transport
					}
					return emulator.BuildResponse(tc.metadata, tc.status), nil
				})
				targets := app.NewTargetResolver(fakeCardContextFactory{
					builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
				}, nil, bytes.NewReader(nil), io.Discard)
				cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
				args := []string{"slot", "show", "82", "--reader", reader, "--adapter", "safenet"}
				if jsonOutput {
					args = append(args, "--json")
				}
				if err := executeCLI(cli, args...); err != nil {
					t.Fatalf("show slot: %v, output %s", err, stdout)
				}
				if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
					t.Fatal("slot diagnostics exposed the transport error")
				}
				if jsonOutput {
					slot := decodeFusionCommand[app.SlotShowResult](t, stdout, "slot-show").Slot
					if slot.FusionContainerError != tc.want || slot.FusionContainerState != adapters.SlotStateUnknown || !slot.CertPresent || slot.PublicKeySource != adapters.PublicKeySourceCertificate {
						t.Fatalf("slot view = %+v", slot)
					}
				} else if !strings.Contains(stdout.String(), "Fusion container state  unknown\n") || !strings.Contains(stdout.String(), "Fusion container error  "+tc.want+"\n") || !strings.Contains(stdout.String(), "certificate") {
					t.Fatalf("slot details = %q", stdout)
				}
			}
		})
	}
}

func TestSafeNetSlotShowOmitsFusionDiagnosticsOnNonFusionReader(t *testing.T) {
	device := newFusionImportDevice(t)
	cli, stdout, _, _ := fusionImportTestCLI(t, device, "SafeNet eToken 5110", nil)
	if err := executeCLI(cli, "slot", "show", "9d", "--json"); err != nil || strings.Contains(stdout.String(), "fusion_container_") {
		t.Fatalf("non-Fusion slot details = %s, %v", stdout, err)
	}
}

func TestSafeNetFusionSlotShowTransactionFailure(t *testing.T) {
	device := newFusionImportDevice(t)
	if err := device.InjectFault(sim.Fault{Point: sim.FaultRejectBefore, Class: sim.CommandMetadata, Occurrence: 1}); err != nil {
		t.Fatal(err)
	}
	if err := device.InjectFault(sim.Fault{Point: sim.FaultEndFails, Occurrence: 2}); err != nil {
		t.Fatal(err)
	}
	cli, stdout, _, card := fusionImportTestCLI(t, device, "", nil)
	if err := executeCLI(cli, "slot", "show", "82", "--json"); err == nil || strings.Contains(stdout.String(), "fusion_container_") {
		t.Fatalf("transaction failure returned slot details = %s, %v", stdout, err)
	}
	assertFusionImportTransactions(t, card, 2)
}

func TestSafeNetFusionWorkflowQualificationNotesCLI(t *testing.T) {
	const skippedSlot = "The Fusion v4.00 hardware qualification run skipped slot 9C because it was occupied."
	const skippedReset = "The Fusion v4.00 hardware qualification run skipped its planned slot reset."
	const certificateExport = "Use cert export to save an existing certificate."
	key := marshalFusionImportKey(t, newFusionImportKey(t, elliptic.P256(), 0))
	for _, tc := range []struct {
		command string
		args    []string
		flags   []string
	}{
		{"key-import", []string{"key", "import"}, []string{"--alg", "p256", "--in", "-"}},
		{"key-delete", []string{"key", "delete"}, nil},
		{"setup-reset-slot", []string{"setup", "reset-slot"}, nil},
	} {
		t.Run(tc.command, func(t *testing.T) {
			for _, slot := range []string{"9c", "9d", "82"} {
				t.Run(slot, func(t *testing.T) {
					device := newFusionImportDevice(t)
					cli, stdout, _, _ := fusionImportTestCLI(t, device, "", key)
					args := append(slices.Clone(tc.args), slot, "--dry-run", "--mgm-stdin", "--json")
					if err := executeCLI(cli, append(args, tc.flags...)...); err != nil {
						t.Fatalf("dry run: %v, output %s", err, stdout)
					}
					result := decodeFusionCommand[app.MutationResult](t, stdout, tc.command)
					if result.Plan == nil {
						t.Fatal("missing dry-run plan")
					}
					notes := result.Plan.Notes
					if slices.Contains(notes, skippedSlot) != (slot == "9c") ||
						slices.Contains(notes, skippedReset) != (tc.command == "setup-reset-slot") ||
						slices.Contains(notes, certificateExport) != (slot == "82") {
						t.Fatalf("unexpected qualification notes: %v", notes)
					}
				})
			}
		})
	}
}

func TestSafeNetRetiredSlotClearCLI(t *testing.T) {
	for _, tc := range []struct {
		command             []string
		action, slot, trace string
	}{
		{command: []string{"key", "delete"}, action: "key-delete", slot: "82", trace: "apdu"},
		{command: []string{"setup", "reset-slot"}, action: "setup-reset-slot", slot: "95", trace: "all"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			device := newFusionTestDevice(t, func(image *catalog.ImageSpec) {
				// Slot 82 has independent synthetic container and certificate data.
				image.Cells["object-0D"] = catalog.CellSpec{ArtifactID: "certificate-synthetic@1"}
				image.FusionGeneration = map[uint]catalog.FusionGenerationState{0xff9010: {PrivatePresent: true, PublicPresent: true}}
			})
			// Slot 95 holds a key imported through the full managed CLI path.
			input := marshalFusionImportKey(t, newFusionImportKey(t, elliptic.P256(), 0))
			cli, stdout, _, _ := fusionImportTestCLI(t, device, "", input)
			if err := executeCLI(cli, "key", "import", "95", "--alg", "p256", "--in", "-", "--mgm-env", fusionImportMGMEnv, "--json"); err != nil {
				t.Fatalf("seed import: %v, output %s", err, stdout)
			}

			before := showFusionSlot(t, device, tc.slot)
			if before.FusionContainerState != adapters.SlotStatePresent {
				t.Fatalf("initial slot state = %+v", before)
			}
			assertFusionRetiredCertificate(t, device)
			unchanged := "95"
			if tc.slot == "95" {
				unchanged = "82"
			}
			neighborBefore := showFusionSlot(t, device, unchanged)
			eventsBefore := len(device.Events())
			command := append(slices.Clone(tc.command), tc.slot)

			cli, stdout, _, card := fusionImportTestCLI(t, device, "", nil)
			dryRun := append(slices.Clone(command), "--dry-run", "--mgm-stdin", "--json")
			if err := executeCLI(cli, dryRun...); err != nil {
				t.Fatalf("dry run tried to use credentials or failed inspection: %v, output %s", err, stdout)
			}
			preview := decodeFusionCommand[app.MutationResult](t, stdout, tc.action)
			if !preview.DryRun || preview.Changed || preview.Plan == nil || preview.DeletionPlan == nil ||
				preview.DeletionPlan.PrivateKeyState != adapters.SlotStateUnknown {
				t.Fatalf("clear preview = %+v", preview)
			}
			notes := strings.Join(preview.Plan.Notes, " ")
			for _, expected := range []string{"Fusion v4.00 hardware qualification matrix", "Use cert export to save an existing certificate", "Private-key state may be unknown", "does not authenticate"} {
				if !strings.Contains(notes, expected) {
					t.Fatalf("clear preview notes missing %q: %s", expected, notes)
				}
			}
			assertFusionImportTransactions(t, card, 2)
			assertFusionImportCommands(t, device.Events()[eventsBefore:], 0, false)

			eventsBefore = len(device.Events())
			cli, stdout, stderr, card := fusionImportTestCLI(t, device, "", nil)
			execute := append(slices.Clone(command), "--yes", "--mgm-env", fusionImportMGMEnv, "--trace", tc.trace, "--json")
			if err := executeCLI(cli, execute...); err != nil {
				t.Fatalf("slot clear: %v, output %s", err, stdout)
			}
			result := decodeFusionCommand[app.MutationResult](t, stdout, tc.action)
			if !result.Changed || result.Deletion == nil || result.Deletion.Outcome != adapters.KeyDeletionPhysical ||
				result.Deletion.Strategy != adapters.KeyDeletionVendorReset || result.Deletion.PrivateKeyState != adapters.SlotStateAbsent {
				t.Fatalf("slot clear result = %+v", result)
			}
			assertFusionImportTransactions(t, card, 3)
			assertFusionImportCommands(t, device.Events()[eventsBefore:], 1, true)
			assertFusionImportTrace(t, card, stderr.String())
			after := showFusionSlot(t, device, tc.slot)
			if after.FusionContainerState != adapters.SlotStateAbsent || after.CertPresent || after.PublicKeySource != "" {
				t.Fatalf("cleared slot state = %+v", after)
			}
			if neighborAfter := showFusionSlot(t, device, unchanged); neighborAfter != neighborBefore {
				t.Fatalf("neighboring slot changed: before = %+v, after = %+v", neighborBefore, neighborAfter)
			}
			cli, stdout, _, _ = fusionImportTestCLI(t, device, "", nil)
			assertFusionImportError(t, executeCLI(cli, "key", "public", tc.slot, "--json"), stdout, 5, "not-found", "")
			if tc.slot == "82" {
				cli, stdout, _, _ = fusionImportTestCLI(t, device, "", nil)
				assertFusionImportError(t, executeCLI(cli, "cert", "export", "82", "--json"), stdout, 5, "not-found", "")
			} else {
				assertFusionRetiredCertificate(t, device)
			}
		})
	}
}

func TestSafeNetRetiredSlotClearFailureCLI(t *testing.T) {
	for _, command := range [][]string{{"key", "delete"}, {"setup", "reset-slot"}} {
		t.Run(strings.Join(command, "-"), func(t *testing.T) {
			device := newFusionTestDevice(t, func(image *catalog.ImageSpec) {
				image.Cells["object-0D"] = catalog.CellSpec{ArtifactID: "certificate-synthetic@1"}
				image.FusionGeneration = map[uint]catalog.FusionGenerationState{0xff9010: {PrivatePresent: true, PublicPresent: true}}
			})
			if err := device.InjectFault(sim.Fault{Class: sim.CommandPutDataFinal, Occurrence: 3, Point: sim.FaultRejectBefore}); err != nil {
				t.Fatal(err)
			}
			cli, stdout, stderr, card := fusionImportTestCLI(t, device, "", nil)
			args := append(slices.Clone(command), "82", "--yes", "--mgm-env", fusionImportMGMEnv, "--trace", "all", "--json")
			assertFusionImportError(t, executeCLI(cli, args...), stdout, 7, "partial-failure", "clear private key")
			if !strings.Contains(stdout.String(), "piv slot show 82") || !strings.Contains(stdout.String(), "piv setup reset-slot 82") {
				t.Fatalf("partial failure omitted single-slot recovery: %s", stdout)
			}
			assertFusionImportTrace(t, card, stderr.String())
			assertFusionImportCommands(t, device.Events(), 1, true)
			state := showFusionSlot(t, device, "82")
			if state.FusionContainerState != adapters.SlotStatePresent || state.CertPresent {
				t.Fatalf("partially cleared slot = %+v", state)
			}
		})
	}
}

func TestSafeNetRetiredSlotCLIGuards(t *testing.T) {
	t.Run("non-Fusion reader", func(t *testing.T) {
		for _, args := range [][]string{
			{"slot", "show", "82"}, {"key", "public", "82"}, {"cert", "export", "82"},
			{"key", "delete", "82", "--mgm-stdin", "--dry-run"}, {"key", "delete", "82", "--mgm-stdin", "--yes"},
			{"setup", "reset-slot", "82", "--mgm-stdin", "--dry-run"}, {"setup", "reset-slot", "82", "--mgm-stdin", "--yes"},
		} {
			device := newFusionImportDevice(t)
			cli, stdout, _, card := fusionImportTestCLI(t, device, "SafeNet eToken 5110", nil)
			assertFusionImportError(t, executeCLI(cli, append(args, "--json")...), stdout, 4, "unsupported-capability", "requires a SafeNet Fusion token")
			assertFusionImportTransactions(t, card, 1)
			assertFusionImportCommands(t, device.Events(), 0, false)
		}
	})
	t.Run("invalid mutation slot", func(t *testing.T) {
		for _, command := range [][]string{{"key", "delete"}, {"setup", "reset-slot"}} {
			for _, slot := range []string{"9b", "f9", "81", "96"} {
				device := newFusionImportDevice(t)
				cli, stdout, _, card := fusionImportTestCLI(t, device, "", nil)
				args := append(slices.Clone(command), slot, "--mgm-stdin", "--yes", "--json")
				assertFusionImportError(t, executeCLI(cli, args...), stdout, 1, "usage-error", "slot")
				assertFusionImportTransactions(t, card, 0)
			}
		}
	})
}

func TestSafeNetRetiredSlotCLIHelp(t *testing.T) {
	for _, command := range [][]string{
		{"slot", "show"}, {"key", "public"}, {"cert", "export"}, {"cert", "import"}, {"cert", "delete"}, {"key", "delete"}, {"setup", "reset-slot"},
	} {
		cli, stdout, _ := newTestCLI(t, nil, bytes.NewReader(nil))
		if err := executeCLI(cli, append(command, "--help")...); err != nil || !strings.Contains(stdout.String(), "82 through 95") {
			t.Fatalf("%v help = %q, %v", command, stdout, err)
		}
	}
}

func TestSafeNetRetiredSlotCLIUnprovenReadFailure(t *testing.T) {
	for _, command := range [][]string{{"cert", "export"}, {"key", "public"}} {
		t.Run(strings.Join(command, "-"), func(t *testing.T) {
			const reader = "SafeNet eToken Fusion"
			card := newReadyCard().(*emulator.Card)
			card.EnqueueResponse(0xCB, nil, 0x6101)
			card.SetResponse(0xC0, nil, iso7816.SwFileNotFound)
			card.SetResponse(0xCB, nil, iso7816.SwWrongData)
			targets := app.NewTargetResolver(fakeCardContextFactory{
				builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
			}, nil, bytes.NewReader(nil), io.Discard)
			cli, stdout, _ := newTestCLI(t, targets, bytes.NewReader(nil))
			err := executeCLI(cli, append(command, "82", "--reader", reader, "--adapter", "safenet", "--json")...)
			assertFusionImportError(t, err, stdout, 7, "transport-failure", "could not establish")
		})
	}
}

func showFusionSlot(t *testing.T, device *sim.Device, slot string) app.SlotView {
	t.Helper()
	cli, stdout, _, card := fusionImportTestCLI(t, device, "", nil)
	if err := executeCLI(cli, "slot", "show", slot, "--json"); err != nil {
		t.Fatalf("show slot %s: %v, output %s", slot, err, stdout)
	}
	assertFusionImportTransactions(t, card, 2)
	result := decodeFusionCommand[app.SlotShowResult](t, stdout, "slot-show").Slot
	if result.FusionContainerState != adapters.SlotStateUnknown && strings.Contains(stdout.String(), `"fusion_container_error"`) {
		t.Fatalf("successful slot status included a diagnostic: %s", stdout)
	}
	return result
}

func assertFusionRetiredCertificate(t *testing.T, device *sim.Device) {
	t.Helper()
	fixture, ok := catalog.Builtin().Artifact("certificate-synthetic@1")
	if !ok {
		t.Fatal("missing synthetic certificate")
	}
	cli, stdout, _, card := fusionImportTestCLI(t, device, "", nil)
	if err := executeCLI(cli, "cert", "export", "82", "--format", "der", "--json"); err != nil {
		t.Fatalf("export retired certificate: %v, output %s", err, stdout)
	}
	result := decodeFusionCommand[app.ArtifactResult](t, stdout, "cert-export")
	if result.Kind != "certificate" || result.Format != "der" || result.Data != base64.StdEncoding.EncodeToString(fixture.Data) {
		t.Fatal("retired certificate export differs from the seeded DER")
	}
	assertFusionImportTransactions(t, card, 2)
}

func decodeFusionCommand[T any](t *testing.T, stdout *bytes.Buffer, command string) T {
	t.Helper()
	var envelope commandEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	var result T
	if err := json.Unmarshal(envelope.Result, &result); err != nil || envelope.Command != command || envelope.Target.Adapter != "safenet" {
		t.Fatalf("unexpected %s response: %s (%v)", command, stdout, err)
	}
	return result
}
