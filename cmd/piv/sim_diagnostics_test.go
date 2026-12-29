//go:build darwin || linux

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestVirtualYubiKeyObjectListJSON(t *testing.T) {
	certificate, err := os.ReadFile("../../emulator/internal/profile/artifacts/certificate.der")
	if err != nil {
		t.Fatal(err)
	}
	for _, model := range []string{
		"yubikey-neo-3.4.9", "yubikey-4-4.2.8", "yubikey-5c-nfc-5.4.3",
		"yubikey-5c-nfc-5.7.3", "yubikey-5c-nfc-5.7.4",
	} {
		t.Run(model, func(t *testing.T) {
			storePath := filepath.Join(t.TempDir(), "cards")
			repo, err := store.OpenDir(storePath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = repo.Close() })
			device, err := sim.Create(t.Context(), repo, "diagnostics", sim.Spec{
				Model: model,
				Slots: map[piv.Slot]sim.Slot{piv.SlotSignature: {Certificate: certificate}},
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := device.Connect()
			if err != nil {
				t.Fatal(err)
			}
			client := piv.NewClient(conn)
			if err := client.Select(); err != nil {
				t.Fatal(err)
			}
			certificateObject, err := client.GetData(piv.ObjectCertDigitalSig)
			if err != nil {
				t.Fatal(err)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}

			physical := &forbiddenPhysicalFactory{}
			targets := app.NewTargetResolver(physical, nil, nil, nil)
			cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
			err = executeCLI(cli, "--sim-store", storePath, "--sim-id", "diagnostics", "--json", "diag", "object", "list")
			if err != nil {
				t.Fatalf("diag object list: %v, stdout %s, stderr %s", err, stdout, stderr)
			}
			var result struct {
				Command string               `json:"command"`
				Result  app.ObjectListResult `json:"result"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || result.Command != "diag-object-list" {
				t.Fatalf("object list JSON = %s (%v)", stdout, err)
			}
			known := piv.KnownObjects()
			if len(result.Result.Objects) != len(known) {
				t.Fatalf("object count = %d, want %d", len(result.Result.Objects), len(known))
			}
			for index, object := range result.Result.Objects {
				want := known[index]
				wantTag := strings.ToUpper(hex.EncodeToString(iso7816.EncodeTag(want.Tag)))
				wantPresent := want.Tag == piv.ObjectCertDigitalSig
				wantSize := 0
				if wantPresent {
					wantSize = len(certificateObject)
				}
				if object.Name != want.Name || object.Tag != wantTag || object.Present != wantPresent || object.Size != wantSize {
					t.Fatalf("object %s = %+v, want present=%t size=%d", wantTag, object, wantPresent, wantSize)
				}
			}
			if physical.calls.Load() != 0 {
				t.Fatal("virtual diagnostics reached the physical backend")
			}
		})
	}
}
