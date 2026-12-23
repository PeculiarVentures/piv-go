package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/piv"
)

const fusionImportMGMEnv = "PIV_TEST_FUSION_IMPORT_MGM_KEY"

func TestSafeNetKeyImportCLI(t *testing.T) {
	for _, tc := range []struct {
		algorithm string
		curve     elliptic.Curve
		rsaBits   int
		trace     string
	}{
		{algorithm: "p256", curve: elliptic.P256(), trace: "apdu"},
		{algorithm: "p384", curve: elliptic.P384(), trace: "all"},
		{algorithm: "rsa2048", rsaBits: 2048, trace: "apdu"},
		{algorithm: "rsa3072", rsaBits: 3072, trace: "all"},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			key := newFusionImportKey(t, tc.curve, tc.rsaBits)
			expected, err := x509.MarshalPKIXPublicKey(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			input := marshalFusionImportKey(t, key)
			for _, slot := range []string{"9a", "9c", "9d", "9e", "95"} {
				t.Run(slot, func(t *testing.T) {
					device := newFusionImportDevice(t)
					cli, stdout, stderr, card := fusionImportTestCLI(t, device, "", input)
					err := executeCLI(cli, "key", "import", slot, "--alg", tc.algorithm, "--in", "-", "--mgm-env", fusionImportMGMEnv, "--trace", tc.trace, "--json")
					if err != nil {
						t.Fatalf("managed import: %v, output %s", err, stdout)
					}
					if result := decodeFusionImportResult(t, stdout); !result.Changed || result.DryRun || result.Algorithm != tc.algorithm {
						t.Fatalf("unexpected key import result %+v", result)
					}
					assertFusionImportTransactions(t, card, 2) // Reader selection, then the complete import.
					assertFusionImportCommands(t, device.Events(), 1, true)
					if len(card.secretFragments) <= 2 {
						t.Fatal("test transport did not record a private component for the trace assertion")
					}
					assertFusionImportTrace(t, card, stderr.String())

					cli, _, _, _ = fusionImportTestCLI(t, device, "", nil)
					path := filepath.Join(t.TempDir(), "public.der")
					if err := executeCLI(cli, "key", "public", slot, "--format", "der", "--out", path); err != nil {
						t.Fatalf("reconnect and export public key: %v", err)
					}
					actual, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(actual, expected) {
						t.Fatal("exported public key does not match the input")
					}
				})
			}
		})
	}
}

func TestSafeNetKeyImportCLIDryRun(t *testing.T) {
	device := newFusionImportDevice(t)
	input := marshalFusionImportKey(t, newFusionImportKey(t, elliptic.P256(), 0))
	cli, stdout, _, card := fusionImportTestCLI(t, device, "", input)
	if err := executeCLI(cli, "key", "import", "0x82", "--alg", "p256", "--in", "-", "--mgm-stdin", "--dry-run", "--json"); err != nil {
		t.Fatalf("dry run tried to resolve the missing management key: %v, output %s", err, stdout)
	}
	if result := decodeFusionImportResult(t, stdout); !result.DryRun || result.Plan == nil || result.Changed {
		t.Fatalf("unexpected dry-run result %+v", result)
	}
	plan := strings.ToLower(stdout.String())
	if !strings.Contains(plan, "empty safenet fusion slot 82") || !strings.Contains(plan, "aes-128") || !strings.Contains(plan, "a live import checks") || strings.Contains(plan, "replace") ||
		!strings.Contains(plan, "default pin and touch policies") || !strings.Contains(plan, "hardware qualification for this slot is pending") || !strings.Contains(plan, "use cert export to save an existing certificate") {
		t.Fatalf("unexpected dry-run plan %s", stdout)
	}
	assertFusionImportTransactions(t, card, 1)
	assertFusionImportCommands(t, device.Events(), 0, false)
}

func TestSafeNetKeyImportCLIRejectsUnsupportedOptionsBeforeReadingKey(t *testing.T) {
	for _, tc := range []struct {
		name, reader, slot, algorithm string
		flags                         []string
	}{
		{name: "non-Fusion reader", reader: "SafeNet eToken 5110", slot: "9c", algorithm: "p256"},
		{name: "retired slot on YubiKey", reader: "YubiKey Test", slot: "82", algorithm: "p256"},
		{name: "RSA-4096", slot: "9d", algorithm: "rsa4096"},
		{name: "other algorithm", slot: "9d", algorithm: "ed25519"},
		{name: "PIN policy", slot: "9d", algorithm: "p256", flags: []string{"--pin-policy", "once"}},
		{name: "touch policy", slot: "9d", algorithm: "p256", flags: []string{"--touch-policy", "always"}},
		{name: "standard adapter", slot: "9d", algorithm: "p256", flags: []string{"--adapter", "standard"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device := newFusionImportDevice(t)
			for _, dryRun := range []bool{false, true} {
				cli, stdout, _, card := fusionImportTestCLI(t, device, tc.reader, nil)
				args := []string{"key", "import", tc.slot, "--alg", tc.algorithm, "--in", filepath.Join(t.TempDir(), "missing"), "--mgm-stdin", "--json"}
				args = append(args, tc.flags...)
				if dryRun {
					args = append(args, "--dry-run")
				}
				assertFusionImportError(t, executeCLI(cli, args...), stdout, 4, "unsupported-capability", "")
				assertFusionImportTransactions(t, card, 1)
			}
			assertFusionImportCommands(t, device.Events(), 0, false)
		})
	}
}

func TestSafeNetKeyImportCLIRejectsInvalidSlotsBeforeConnecting(t *testing.T) {
	for _, slot := range []string{"9b", "f9", "81", "96", "invalid"} {
		t.Run(slot, func(t *testing.T) {
			device := newFusionImportDevice(t)
			cli, stdout, _, card := fusionImportTestCLI(t, device, "", nil)
			err := executeCLI(cli, "key", "import", slot, "--alg", "p256", "--in", "-", "--mgm-stdin", "--json")
			assertFusionImportError(t, err, stdout, 1, "usage-error", "slot")
			assertFusionImportTransactions(t, card, 0)
			if len(device.Events()) != 0 {
				t.Fatal("invalid import slot sent card commands")
			}
		})
	}
}

func TestSafeNetRetiredSlotRemainsUnavailableForKeyGeneration(t *testing.T) {
	device := newFusionImportDevice(t)
	cli, stdout, _, card := fusionImportTestCLI(t, device, "", nil)
	err := executeCLI(cli, "key", "generate", "82", "--alg", "p256", "--mgm-stdin", "--json")
	assertFusionImportError(t, err, stdout, 1, "usage-error", "unsupported slot")
	assertFusionImportTransactions(t, card, 0)
}

func TestSafeNetKeyImportCLILocalValidation(t *testing.T) {
	for _, tc := range []struct {
		name, algorithm, credential, code, message string
		exitCode                                   int
	}{
		{name: "key mismatch", algorithm: "p384", code: "usage-error", message: "P-384 private key", exitCode: 1},
		{name: "non AES-128 management key", algorithm: "p256", credential: strings.Repeat("aa", 24), code: "unsupported-capability", message: "16-byte AES-128", exitCode: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device := newFusionImportDevice(t)
			t.Setenv(fusionImportMGMEnv, tc.credential)
			input := marshalFusionImportKey(t, newFusionImportKey(t, elliptic.P256(), 0))
			cli, stdout, _, card := fusionImportTestCLI(t, device, "", input)
			err := executeCLI(cli, "key", "import", "9d", "--alg", tc.algorithm, "--in", "-", "--mgm-env", fusionImportMGMEnv, "--json")
			assertFusionImportError(t, err, stdout, tc.exitCode, tc.code, tc.message)
			assertFusionImportTransactions(t, card, 1)
			assertFusionImportCommands(t, device.Events(), 0, false)
		})
	}
}

func TestSafeNetKeyImportCLIPersistedSimulatorRefused(t *testing.T) {
	cli, stdout, _ := newTestCLI(t, nil, bytes.NewReader(nil))
	err := executeCLI(cli, "key", "import", "9d", "--alg", "p256", "--in", "-", "--mgm-stdin", "--sim-store", t.TempDir(), "--sim-id", "fusion", "--json")
	assertFusionImportError(t, err, stdout, 4, "unsupported-capability", "private keys cannot be imported in virtual mode")
}

func TestSafeNetKeyImportCLIAuthenticationFailure(t *testing.T) {
	device := newFusionImportDevice(t)
	t.Setenv(fusionImportMGMEnv, strings.Repeat("4a", 16))
	input := marshalFusionImportKey(t, newFusionImportKey(t, elliptic.P256(), 0))
	cli, stdout, stderr, card := fusionImportTestCLI(t, device, "", input)
	err := executeCLI(cli, "key", "import", "9d", "--alg", "p256", "--in", "-", "--mgm-env", fusionImportMGMEnv, "--trace", "apdu", "--json")
	assertFusionImportError(t, err, stdout, 6, "operation-refused", "failed at authentication")
	if !strings.Contains(stdout.String(), "No key writes were sent") {
		t.Fatal("credential failure did not report that no key writes were sent")
	}
	assertFusionImportCommands(t, device.Events(), 1, false)
	assertFusionImportTrace(t, card, stderr.String())
}

func TestSafeNetKeyImportCLIOccupiedSlot(t *testing.T) {
	device := newFusionImportDevice(t)
	input := marshalFusionImportKey(t, newFusionImportKey(t, elliptic.P256(), 0))
	cli, stdout, _, _ := fusionImportTestCLI(t, device, "", input)
	args := []string{"key", "import", "9d", "--alg", "p256", "--in", "-", "--mgm-env", fusionImportMGMEnv, "--json"}
	if err := executeCLI(cli, args...); err != nil {
		t.Fatalf("preload slot 9D: %v, output %s", err, stdout)
	}
	before, eventsBefore := device.Info().Revision, len(device.Events())
	cli, stdout, stderr, card := fusionImportTestCLI(t, device, "", input)
	assertFusionImportError(t, executeCLI(cli, append(args, "--trace", "all")...), stdout, 6, "operation-refused", "contains a key or public data")
	assertFusionImportTransactions(t, card, 2)
	assertFusionImportCommands(t, device.Events()[eventsBefore:], 1, false)
	assertFusionImportTrace(t, card, stderr.String())
	if device.Info().Revision != before {
		t.Fatal("occupied slot rejection changed the card")
	}
}

func TestSafeNetKeyImportCLIFailures(t *testing.T) {
	for _, tc := range []struct {
		name, algorithm, message string
		curve                    elliptic.Curve
		rsaBits                  int
		fault                    sim.Fault
	}{
		{name: "component rejected after staging", algorithm: "p256", curve: elliptic.P256(), message: "import EC curve coefficient a", fault: sim.Fault{Class: sim.CommandPutData, Occurrence: 2, Point: sim.FaultRejectBefore}},
		{name: "mirror read continuation", algorithm: "rsa2048", rsaBits: 2048, message: "verify imported public key", fault: sim.Fault{Class: sim.CommandGetResponse, Occurrence: 1, Point: sim.FaultRejectBefore}},
		{name: "transaction cleanup after verification", algorithm: "p256", curve: elliptic.P256(), message: "completed before card transaction cleanup failed", fault: sim.Fault{Occurrence: 2, Point: sim.FaultEndFails}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device := newFusionImportDevice(t)
			if err := device.InjectFault(tc.fault); err != nil {
				t.Fatal(err)
			}
			input := marshalFusionImportKey(t, newFusionImportKey(t, tc.curve, tc.rsaBits))
			cli, stdout, stderr, card := fusionImportTestCLI(t, device, "", input)
			err := executeCLI(cli, "key", "import", "9d", "--alg", tc.algorithm, "--in", "-", "--mgm-env", fusionImportMGMEnv, "--trace", "all", "--json")
			assertFusionImportError(t, err, stdout, 7, "partial-failure", tc.message)
			if tc.fault.Point != sim.FaultEndFails && (!strings.Contains(stdout.String(), "piv slot show 9d") || !strings.Contains(stdout.String(), "piv setup reset-slot 9d")) {
				t.Fatalf("partial import response omitted single-slot recovery: %s", stdout)
			}
			assertFusionImportTransactions(t, card, 2)
			assertFusionImportCommands(t, device.Events(), 1, true)
			assertFusionImportTrace(t, card, stderr.String())
			if err := device.Problems(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func newFusionImportDevice(t *testing.T) *sim.Device {
	t.Helper()
	return newFusionTestDevice(t, nil)
}

func newFusionTestDevice(t *testing.T, configure func(*catalog.ImageSpec)) *sim.Device {
	t.Helper()
	image, err := catalog.Builtin().Image("fusion-public@1")
	if err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(&image)
	}
	mgm := bytes.Repeat([]byte{0x3c}, 16)
	device, err := sim.Create(context.Background(), store.NewMemory(), "cli-fusion-import", image, sim.NewCredentials("246810", "13572468", mgm))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	t.Setenv(fusionImportMGMEnv, hex.EncodeToString(mgm))
	t.Setenv("PIV_MANAGEMENT_KEY", "")
	t.Setenv("PIV_ADAPTER", "")
	return device
}

func newFusionImportKey(t *testing.T, curve elliptic.Curve, rsaBits int) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	if curve != nil {
		key, err = ecdsa.GenerateKey(curve, rand.Reader)
	} else {
		key, err = rsa.GenerateKey(rand.Reader, rsaBits)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func marshalFusionImportKey(t *testing.T, key crypto.PrivateKey) []byte {
	t.Helper()
	input, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return input
}

func fusionImportTestCLI(t *testing.T, device *sim.Device, reader string, input []byte) (*cli, *bytes.Buffer, *bytes.Buffer, *fusionImportTestCard) {
	t.Helper()
	conn, err := device.Connect()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	card := &fusionImportTestCard{Conn: conn}
	if reader == "" {
		reader = device.Info().ReaderName
	}
	targets := app.NewTargetResolver(fakeCardContextFactory{
		builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
	}, nil, bytes.NewReader(nil), io.Discard)
	t.Setenv("PIV_READER", reader)
	cli, stdout, stderr := newTestCLI(t, targets, bytes.NewReader(input))
	return cli, stdout, stderr, card
}

type fusionImportTestCard struct {
	*sim.Conn
	begun, ended         int
	outside              bool
	secretFragments      [][]byte
	transportErrorDetail string
}

func (c *fusionImportTestCard) Begin() error { return c.BeginContext(context.Background()) }

func (c *fusionImportTestCard) BeginContext(ctx context.Context) error {
	if err := c.Conn.BeginContext(ctx); err != nil {
		return err
	}
	c.begun++
	return nil
}

func (c *fusionImportTestCard) End() error {
	c.ended++
	return c.Conn.End()
}

func (c *fusionImportTestCard) DirectAPDUResponses(transport any) bool { return c == transport }

func (c *fusionImportTestCard) Transmit(command []byte) ([]byte, error) {
	c.outside = c.outside || c.begun-c.ended != 1
	response, err := c.Conn.Transmit(command)
	switch command[1] {
	case 0x87:
		if len(command) >= 26 {
			c.secretFragments = append(c.secretFragments, bytes.Clone(command[9:25]))
		}
		if len(response) == 22 {
			c.secretFragments = append(c.secretFragments, bytes.Clone(response[4:20]))
		}
	case 0xdb:
		// Keep a sample of synthetic private key material for trace assertions.
		if len(command) >= 27 && bytes.Equal(command[5:9], []byte{0x5c, 0x03, 0xff, 0x90}) && bytes.Equal(command[10:12], []byte{0x7f, 0x48}) {
			c.secretFragments = append(c.secretFragments, bytes.Clone(command[len(command)-17:len(command)-1]))
		}
	}
	if err != nil && c.transportErrorDetail != "" {
		err = fmt.Errorf("%s: %w", c.transportErrorDetail, err)
	}
	return response, err
}

func assertFusionImportTrace(t *testing.T, card *fusionImportTestCard, trace string) {
	t.Helper()
	if !strings.Contains(trace, "APDU") || len(card.secretFragments) < 2 {
		t.Fatal("expected APDU tracing and a management authentication exchange")
	}
	compact := strings.ReplaceAll(strings.ToLower(trace), " ", "")
	for _, fragment := range card.secretFragments {
		if strings.Contains(compact, hex.EncodeToString(fragment)) {
			t.Fatal("APDU trace contains private key or authentication material")
		}
	}
}

func decodeFusionImportResult(t *testing.T, stdout *bytes.Buffer) app.MutationResult {
	t.Helper()
	var envelope commandEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	var result app.MutationResult
	if err := json.Unmarshal(envelope.Result, &result); err != nil || envelope.Command != "key-import" || envelope.Target.Adapter != "safenet" {
		t.Fatalf("unexpected key import response %+v (%v)", envelope, err)
	}
	return result
}

func assertFusionImportTransactions(t *testing.T, card *fusionImportTestCard, want int) {
	t.Helper()
	if card.begun != want || card.ended != want || card.outside {
		t.Fatalf("card transactions began=%d ended=%d APDU outside transaction=%t, want %d transaction(s)", card.begun, card.ended, card.outside, want)
	}
}

func assertFusionImportCommands(t *testing.T, events []sim.Event, wantAuth int, wantWrites bool) {
	t.Helper()
	var challenges, responses, writes int
	for _, event := range events {
		switch event.Class {
		case sim.CommandGAChallenge:
			challenges++
		case sim.CommandGAResponse:
			responses++
		case sim.CommandPutData, sim.CommandPutDataFinal:
			writes++
		case sim.CommandGenerateKey, sim.CommandImportKey, sim.CommandVerify:
			t.Fatalf("managed Fusion import issued %s", event.Class)
		}
	}
	if challenges != wantAuth || responses != wantAuth || (writes > 0) != wantWrites {
		t.Fatalf("got %d challenge(s), %d response(s), %d write(s), want %d authentication exchange(s) and writes=%t", challenges, responses, writes, wantAuth, wantWrites)
	}
}

func assertFusionImportError(t *testing.T, err error, stdout *bytes.Buffer, wantExitCode int, wantCode, wantMessage string) {
	t.Helper()
	var exit *app.ExitError
	if !errors.As(err, &exit) || exit.Code != wantExitCode {
		t.Fatalf("unexpected exit error %v, output %s", err, stdout)
	}
	var envelope struct {
		Error *app.CLIError `json:"error"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil || envelope.Error == nil || envelope.Error.Code != wantCode || !strings.Contains(envelope.Error.Message, wantMessage) {
		t.Fatalf("unexpected CLI error output %s (%v)", stdout, err)
	}
}
