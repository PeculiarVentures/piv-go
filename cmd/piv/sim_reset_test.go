//go:build darwin || linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestVirtualYubiKeyFactoryResetAndRestore(t *testing.T) {
	for _, tc := range []struct {
		model     string
		algorithm byte
		attest    bool
	}{
		{"yubikey-neo-3.4.9", piv.Alg3DES, false},
		{"yubikey-4-4.2.8", piv.Alg3DES, false},
		{"yubikey-5c-nfc-5.4.3", piv.Alg3DES, true},
		{"yubikey-5c-nfc-5.7.3", piv.AlgAES192, true},
		{"yubikey-5c-nfc-5.7.4", piv.AlgAES192, true},
	} {
		t.Run(tc.model, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "cards")
			repo, err := store.OpenDir(root)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = repo.Close() })
			kit := sim.NewCredentials("654321", "87654321", bytes.Repeat([]byte{0xa7}, 24))
			spec := sim.Spec{Model: tc.model,
				Slots:   map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256, SyntheticCertificate: true}},
				Retries: sim.Retries{PIN: &sim.Retry{Max: 5, Left: 4}, PUK: &sim.Retry{Max: 6, Left: 5}},
			}
			if tc.attest {
				spec.AttestationAlgorithm = piv.AlgECCP384
			}
			device, err := sim.Create(t.Context(), repo, "selected", spec, kit)
			if err != nil {
				t.Fatal(err)
			}
			original := device.Info()
			client, session := virtualResetSession(t, device)
			adapter := yubikey.NewAdapter()
			public, err := adapter.ReadPublicKey(session, piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			certificate, err := client.ReadCertificate(piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			var issuer []byte
			if tc.attest {
				issuer, err = adapter.AttestationCertificate(session)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			sibling, err := sim.Create(t.Context(), repo, "other", spec, kit)
			if err != nil {
				t.Fatal(err)
			}
			if err := sibling.Close(); err != nil {
				t.Fatal(err)
			}
			otherPath := filepath.Join(root, "other.json")
			otherBefore, err := os.ReadFile(otherPath)
			if err != nil {
				t.Fatal(err)
			}
			physical := &forbiddenPhysicalFactory{}
			targets := app.NewTargetResolver(physical, nil, nil, nil)
			cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(nil))
			if err := executeCLI(cli, "--sim-store", root, "--sim-id", "selected", "setup", "reset", "--yes", "--json"); err != nil {
				t.Fatalf("virtual factory reset: %v, stdout %s, stderr %s", err, stdout, stderr)
			}
			var reset struct {
				Command string             `json:"command"`
				Result  app.MutationResult `json:"result"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &reset); err != nil || reset.Command != "setup-reset" || !reset.Result.Changed || reset.Result.DryRun {
				t.Fatalf("reset response = %s (%v)", stdout, err)
			}
			device, err = sim.Open(t.Context(), repo, "selected")
			if err != nil {
				t.Fatal(err)
			}
			info := device.Info()
			if info.ReaderID != original.ReaderID || info.Serial != original.Serial {
				t.Fatal("factory reset changed card identity")
			}
			for _, ref := range []string{"pin", "puk"} {
				if got := info.Counters[ref]; got.Limit != 3 || got.Left != 3 || got.Blocked {
					t.Fatalf("factory %s counter = %+v", ref, got)
				}
			}
			client, session = virtualResetSession(t, device)
			factory, err := sim.FactoryCredentials(tc.model)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.VerifyPIN(factory.PIN()); err != nil {
				t.Fatalf("factory PIN: %v", err)
			}
			if err := client.ChangePUK(factory.PUK(), factory.PUK()); err != nil {
				t.Fatalf("factory PUK: %v", err)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(tc.algorithm, factory.MGM()); err != nil {
				t.Fatalf("factory management key: %v", err)
			}
			if _, err := client.ReadCertificate(piv.SlotAuthentication); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("certificate after factory reset: %v", err)
			}
			if _, err := adapter.ReadPublicKey(session, piv.SlotAuthentication); !errors.Is(err, piv.ErrPublicKeyNotFound) {
				t.Fatalf("public key after factory reset: %v", err)
			}
			if tc.attest {
				if got, err := adapter.AttestationCertificate(session); err != nil || !bytes.Equal(got, issuer) {
					t.Fatalf("attestation CA after factory reset: %v", err)
				}
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			cli, stdout, stderr = newTestCLI(t, targets, bytes.NewReader(nil))
			if err := executeCLI(cli, "sim", "restore", "--store", root, "--id", "selected", "--confirm-id", "selected", "--json"); err != nil {
				t.Fatalf("restore initial state: %v, stdout %s, stderr %s", err, stdout, stderr)
			}
			device, err = sim.Open(t.Context(), repo, "selected")
			if err != nil {
				t.Fatal(err)
			}
			defer device.Close()
			for _, ref := range []string{"pin", "puk"} {
				if got := device.Info().Counters[ref]; got != original.Counters[ref] {
					t.Fatalf("restored %s counter = %+v, want %+v", ref, got, original.Counters[ref])
				}
			}
			client, session = virtualResetSession(t, device)
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatalf("restored PIN: %v", err)
			}
			if err := client.ChangePUK(kit.PUK(), kit.PUK()); err != nil {
				t.Fatalf("restored PUK: %v", err)
			}
			if err := client.AuthenticateManagementKeyWithAlgorithm(tc.algorithm, kit.MGM()); err != nil {
				t.Fatalf("restored management key: %v", err)
			}
			if got, err := client.ReadCertificate(piv.SlotAuthentication); err != nil || !bytes.Equal(got, certificate) {
				t.Fatalf("restored certificate: %v", err)
			}
			if got, err := adapter.ReadPublicKey(session, piv.SlotAuthentication); err != nil || !piv.PublicKeysEqual(got, public) {
				t.Fatalf("restored public key: %v", err)
			}
			otherAfter, err := os.ReadFile(otherPath)
			if err != nil || !bytes.Equal(otherBefore, otherAfter) {
				t.Fatalf("another virtual card changed: %v", err)
			}
			if physical.calls.Load() != 0 {
				t.Fatal("virtual reset or restore reached physical readers")
			}
		})
	}
}

func virtualResetSession(t *testing.T, device *sim.Device) (*piv.Client, *adapters.Session) {
	t.Helper()
	conn, err := device.Connect()
	if err != nil {
		t.Fatal(err)
	}
	client := piv.NewClient(conn)
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	return client, adapters.NewSession(client, adapters.WithReaderName(device.Info().ReaderName))
}

func TestVirtualResetConfirmationAndSetupGuards(t *testing.T) {
	for _, tc := range []struct {
		name, input, model string
		args               []string
		exit               int
		changed            bool
	}{
		{"dry run", "", "yubikey-neo-3.4.9", []string{"setup", "reset", "--dry-run"}, 0, false},
		{"noninteractive confirmation", "", "yubikey-neo-3.4.9", []string{"setup", "reset", "--non-interactive"}, 6, false},
		{"cancelled confirmation", "n\n", "yubikey-neo-3.4.9", []string{"setup", "reset"}, 6, false},
		{"accepted confirmation", "yes\n", "yubikey-neo-3.4.9", []string{"setup", "reset"}, 0, true},
		{"initialization", "", "yubikey-neo-3.4.9", []string{"setup", "init", "--yes"}, 4, false},
		{"slot reset", "", "yubikey-neo-3.4.9", []string{"setup", "reset-slot", "9a", "--yes"}, 4, false},
		{"other adapter", "", "yubikey-neo-3.4.9", []string{"setup", "reset", "--yes", "--adapter", "standard"}, 1, false},
		{"Fusion", "", "safenet-fusion-4.00", []string{"setup", "reset", "--yes"}, 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "cards")
			repo, err := store.OpenDir(root)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = repo.Close() })
			device, err := sim.Create(t.Context(), repo, "confirm", sim.Spec{Model: tc.model, Retries: sim.Retries{PIN: &sim.Retry{Left: 1}}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(root, "confirm.json")
			before, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			physical := &forbiddenPhysicalFactory{}
			targets := app.NewTargetResolver(physical, nil, nil, nil)
			cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader([]byte(tc.input)))
			args := append([]string{"--sim-store", root, "--sim-id", "confirm", "--json"}, tc.args...)
			err = executeCLI(cli, args...)
			var exitErr *app.ExitError
			if tc.exit == 0 && err != nil || tc.exit != 0 && (!errors.As(err, &exitErr) || exitErr.Code != tc.exit) {
				t.Fatalf("command exit = %v, want %d, stdout %s, stderr %s", err, tc.exit, stdout, stderr)
			}
			if !json.Valid(stdout.Bytes()) {
				t.Fatalf("invalid JSON output: %s", stdout)
			}
			if tc.name == "dry run" {
				var envelope struct{ Result app.MutationResult }
				if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil || !envelope.Result.DryRun || envelope.Result.Changed || envelope.Result.Plan == nil || envelope.Result.Plan.Operation != "reset the token" {
					t.Fatalf("dry-run response = %s (%v)", stdout, err)
				}
			}
			after, err := os.ReadFile(file)
			if err != nil || bytes.Equal(before, after) == tc.changed {
				t.Fatalf("changed snapshot=%t, want %t (%v)", !bytes.Equal(before, after), tc.changed, err)
			}
			if physical.calls.Load() != 0 {
				t.Fatal("virtual command reached physical readers")
			}
		})
	}
}
