package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetFusionKeyGenerateRejectsRSA1024BeforeCredentials(t *testing.T) {
	t.Setenv("PIV_MANAGEMENT_KEY", "")
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "interactive"},
		{name: "management key from stdin", args: []string{"--mgm-stdin"}},
		{name: "dry run", args: []string{"--dry-run"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device := newFusionTestDevice(t, sim.Spec{
				Slots: map[piv.Slot]sim.Slot{
					piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true},
				},
			})
			conn, err := device.Connect()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			before := device.Info()
			targets := app.NewTargetResolver(fakeCardContextFactory{
				builders: map[string]func() piv.Card{before.ReaderName: func() piv.Card { return conn }},
			}, nil, bytes.NewReader(nil), io.Discard)
			input := bytes.NewReader([]byte("unread input\n"))
			inputLength := input.Len()
			cli, stdout, stderr := newTestCLI(t, targets, input)
			args := []string{"key", "generate", "9a", "--alg", "rsa1024", "--reader", before.ReaderName, "--json"}
			err = executeCLI(cli, append(args, tc.args...)...)
			assertFusionImportError(t, err, stdout, 4, "unsupported-capability", "managed RSA-1024 generation is unsupported on SafeNet Fusion")
			if !strings.Contains(stdout.String(), "use --alg p256 or --alg p384") {
				t.Fatalf("missing generation alternatives: %s", stdout)
			}
			if input.Len() != inputLength || strings.Contains(stderr.String(), "Enter management key") {
				t.Fatal("unsupported generation requested management credentials")
			}
			for _, event := range device.Events() {
				if h := event.Header; h != nil && (h.INS == 0x47 || h.INS == 0x87 || h.INS == 0xDB || h.INS == 0xCA || h.CLA == 0x02 && h.INS == 0xA4) {
					t.Fatalf("unsupported generation sent a serial, authentication, or mutation APDU: %+v", event)
				}
			}
			if after := device.Info().Revision; after != before.Revision {
				t.Fatalf("unsupported generation changed revision from %d to %d", before.Revision, after)
			}
		})
	}
}
