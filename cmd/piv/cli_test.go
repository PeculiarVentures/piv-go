package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/piv"
	"github.com/spf13/cobra"
)

type fakeCardContextFactory struct {
	builders    map[string]func() piv.Card
	connectErrs map[string]error
}

type fakeCardContext struct {
	builders    map[string]func() piv.Card
	connectErrs map[string]error
}

type commandEnvelope struct {
	Command string            `json:"command"`
	Target  app.TargetSummary `json:"target"`
	Result  json.RawMessage   `json:"result"`
}

func (f fakeCardContextFactory) NewContext() (app.CardContext, error) {
	return &fakeCardContext{builders: f.builders, connectErrs: f.connectErrs}, nil
}

func (c *fakeCardContext) ListReaders() ([]string, error) {
	readers := make([]string, 0, len(c.builders)+len(c.connectErrs))
	seen := make(map[string]struct{})
	for reader := range c.builders {
		seen[reader] = struct{}{}
		readers = append(readers, reader)
	}
	for reader := range c.connectErrs {
		if _, ok := seen[reader]; ok {
			continue
		}
		readers = append(readers, reader)
	}
	return readers, nil
}

func (c *fakeCardContext) Connect(reader string) (piv.Card, error) {
	if err, ok := c.connectErrs[reader]; ok {
		return nil, err
	}
	builder, ok := c.builders[reader]
	if !ok {
		return nil, fmt.Errorf("unknown reader %s", reader)
	}
	return builder(), nil
}

func (c *fakeCardContext) Release() error { return nil }

func TestVersionJSON(t *testing.T) {
	cli, stdout, stderr := newTestCLI(t, nil, bytes.NewReader(nil))
	err := executeCLI(cli, "version", "--json")
	if err != nil {
		t.Fatalf("execute version: %v", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr, got %q", stderr.String())
	}
	var envelope commandEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatalf("unmarshal version envelope: %v", err)
	}
	if envelope.Command != "version" {
		t.Fatalf("unexpected command %q", envelope.Command)
	}
	var result app.VersionResult
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		t.Fatalf("unmarshal version result: %v", err)
	}
	if result.Binary != "piv" {
		t.Fatalf("unexpected binary %q", result.Binary)
	}
}

func TestFactoryPINHelp(t *testing.T) {
	for _, path := range [][]string{{"pin", "status"}, {"info"}} {
		t.Run(strings.Join(path, " "), func(t *testing.T) {
			cli, stdout, _ := newTestCLI(t, nil, bytes.NewReader(nil))
			if err := executeCLI(cli, append(path, "--help")...); err != nil {
				t.Fatal(err)
			}
			if help := stdout.String(); !strings.Contains(help, "known ordinary YubiKey") || !strings.Contains(help, "unverified on Bio and unidentified devices") {
				t.Fatalf("help omits the factory PIN flag qualification: %s", help)
			}
		})
	}
}

func TestConfigSetShowUnsetJSON(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	cli, _, _ := newTestCLIWithPath(t, configPath, nil, bytes.NewReader(nil))
	if err := executeCLI(cli, "config", "set", "default-reader", "Reader A"); err != nil {
		t.Fatalf("config set: %v", err)
	}

	cli, stdout, _ := newTestCLIWithPath(t, configPath, nil, bytes.NewReader(nil))
	if err := executeCLI(cli, "config", "show", "--json"); err != nil {
		t.Fatalf("config show: %v", err)
	}
	var envelope commandEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatalf("unmarshal config envelope: %v", err)
	}
	var result app.ConfigShowResult
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		t.Fatalf("unmarshal config result: %v", err)
	}
	found := false
	for _, value := range result.Values {
		if value.Key == "default-reader" && value.Value == "Reader A" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected default-reader in config values: %+v", result.Values)
	}

	cli, _, _ = newTestCLIWithPath(t, configPath, nil, bytes.NewReader(nil))
	if err := executeCLI(cli, "config", "unset", "default-reader"); err != nil {
		t.Fatalf("config unset: %v", err)
	}
}

func TestPINVerifyPreservesInputBytes(t *testing.T) {
	const reader = "PIV Test"
	for _, tc := range []struct {
		name  string
		env   string
		stdin string
		want  []byte
	}{
		{name: "environment", env: " Ab1!x ", want: []byte{' ', 'A', 'b', '1', '!', 'x', ' ', 0xFF}},
		{name: "environment LF", env: "123456\n", want: []byte{'1', '2', '3', '4', '5', '6', 0xFF, 0xFF}},
		{name: "environment CRLF", env: "123456\r\n", want: []byte{'1', '2', '3', '4', '5', '6', 0xFF, 0xFF}},
		{name: "environment CR", env: "123456\r", want: []byte{'1', '2', '3', '4', '5', '6', 0xFF, 0xFF}},
		{name: "stdin CRLF", stdin: " Ab1!x \r\n", want: []byte{' ', 'A', 'b', '1', '!', 'x', ' ', 0xFF}},
		{name: "stdin overlength with space", stdin: "Ab12!xyz \n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PIV_PIN", tc.env)
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.SetSuccessResponse(0x20, nil)
			input := strings.NewReader(tc.stdin)
			targets := app.NewTargetResolver(fakeCardContextFactory{
				builders: map[string]func() piv.Card{reader: func() piv.Card { return card }},
			}, nil, input, &bytes.Buffer{})
			cli, _, stderr := newTestCLI(t, targets, bytes.NewReader([]byte(tc.stdin)))
			args := []string{"pin", "verify", "--reader", reader, "--non-interactive"}
			if tc.stdin != "" {
				args = append(args, "--pin-stdin")
			}
			err := executeCLI(cli, args...)
			var verifyCommands [][]byte
			for _, command := range card.TransmittedCommands {
				if command[1] == 0x20 {
					verifyCommands = append(verifyCommands, command)
				}
			}
			if tc.want == nil {
				var exitErr *app.ExitError
				if !errors.As(err, &exitErr) || exitErr.Code != 1 || !strings.Contains(stderr.String(), "verification value must be 1 to 8 bytes long") {
					t.Fatalf("expected a PIN length usage error, got %v, stderr: %s", err, stderr)
				}
				if !strings.Contains(stderr.String(), "including spaces and any multibyte characters") {
					t.Fatalf("expected a hint about counting bytes, got stderr: %s", stderr)
				}
				if len(verifyCommands) != 0 {
					t.Fatal("sent VERIFY with an overlength PIN")
				}
				return
			}
			if err != nil {
				t.Fatalf("pin verify: %v, stderr: %s", err, stderr)
			}
			want := append([]byte{0x00, 0x20, 0x00, 0x80, 0x08}, tc.want...)
			if len(verifyCommands) != 1 || !bytes.Equal(verifyCommands[0], want) {
				t.Fatalf("VERIFY APDUs = %X, want %X", verifyCommands, want)
			}
		})
	}
}

func TestDevicesJSONWithFakeReader(t *testing.T) {
	targets := app.NewTargetResolver(fakeCardContextFactory{
		builders: map[string]func() piv.Card{
			"YubiKey Test": newReadyCard,
		},
		connectErrs: map[string]error{
			"Empty Reader": fmt.Errorf("no card"),
		},
	}, nil, bytes.NewReader(nil), &bytes.Buffer{})
	cli, stdout, _ := newTestCLI(t, targets, bytes.NewReader(nil))
	if err := executeCLI(cli, "devices", "--json"); err != nil {
		t.Fatalf("devices: %v", err)
	}
	var envelope commandEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatalf("unmarshal devices envelope: %v", err)
	}
	var result app.DevicesResult
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		t.Fatalf("unmarshal devices result: %v", err)
	}
	if len(result.Devices) != 2 {
		t.Fatalf("expected 2 devices, got %d", len(result.Devices))
	}
	foundReady := false
	for _, device := range result.Devices {
		if device.Reader == "YubiKey Test" && device.PIVReady && device.Adapter == "yubikey" {
			foundReady = true
		}
	}
	if !foundReady {
		t.Fatalf("expected a ready YubiKey device in %+v", result.Devices)
	}
}

func TestSlotListJSONWithFakeReader(t *testing.T) {
	targets := app.NewTargetResolver(fakeCardContextFactory{
		builders: map[string]func() piv.Card{
			"YubiKey Test": newReadyCard,
		},
	}, nil, bytes.NewReader(nil), &bytes.Buffer{})
	cli, stdout, _ := newTestCLI(t, targets, bytes.NewReader(nil))
	if err := executeCLI(cli, "slot", "list", "--reader", "YubiKey Test", "--json"); err != nil {
		t.Fatalf("slot list: %v", err)
	}
	var envelope commandEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatalf("unmarshal slot list envelope: %v", err)
	}
	if envelope.Target.Adapter != "yubikey" {
		t.Fatalf("expected yubikey adapter, got %q", envelope.Target.Adapter)
	}
	var result app.SlotListResult
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		t.Fatalf("unmarshal slot list result: %v", err)
	}
	if len(result.Slots) != 4 {
		t.Fatalf("expected 4 primary slots, got %d", len(result.Slots))
	}
}

func TestTLVDecodeJSONFromStdin(t *testing.T) {
	stdin := bytes.NewReader([]byte{0x5C, 0x03, 0x5F, 0xC1, 0x02})
	cli, stdout, _ := newTestCLI(t, nil, stdin)
	if err := executeCLI(cli, "diag", "tlv", "decode", "--json", "--in", "-"); err != nil {
		t.Fatalf("tlv decode: %v", err)
	}
	var envelope commandEnvelope
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatalf("unmarshal tlv envelope: %v", err)
	}
	var result app.TLVDecodeResult
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		t.Fatalf("unmarshal tlv result: %v", err)
	}
	if len(result.Nodes) != 1 || result.Nodes[0].Tag != "5C" {
		t.Fatalf("unexpected TLV nodes: %+v", result.Nodes)
	}
}

func TestKeyPolicyFlagsDocumentDeviceDefaults(t *testing.T) {
	cli, _, _ := newTestCLI(t, nil, bytes.NewReader(nil))
	root := cli.rootCommand()
	find := func(path ...string) *cobra.Command {
		current := root
		for _, name := range path {
			found, _, err := current.Find([]string{name})
			if err != nil || found == nil {
				t.Fatalf("command %v not found: %v", path, err)
			}
			current = found
		}
		return current
	}
	for _, path := range [][]string{{"key", "generate"}, {"key", "import"}} {
		command := find(path...)
		for _, flag := range []string{"pin-policy", "touch-policy"} {
			usage := command.Flags().Lookup(flag).Usage
			if !strings.Contains(usage, "device applies its own default") {
				t.Fatalf("%s --%s usage must document device defaults, got %q", strings.Join(path, " "), flag, usage)
			}
		}
	}
}
func newReadyCard() piv.Card {
	card := emulator.NewCard()
	card.RegisterINSHandler(0xA4, func(_ *emulator.Card, _ []byte) ([]byte, error) {
		return emulator.BuildSuccessResponse(nil), nil
	})
	return card
}

func newTestCLI(t *testing.T, targets *app.TargetResolver, stdin *bytes.Reader) (*cli, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	return newTestCLIWithPath(t, filepath.Join(t.TempDir(), "config.yaml"), targets, stdin)
}

func newTestCLIWithPath(t *testing.T, configPath string, targets *app.TargetResolver, stdin *bytes.Reader) (*cli, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	cli, err := newCLIWithDependencies(stdin, stdout, stderr, configPath, targets)
	if err != nil {
		t.Fatalf("newCLIWithDependencies: %v", err)
	}
	return cli, stdout, stderr
}

func executeCLI(cli *cli, args ...string) error {
	err := runCLI(cli, args)
	if err == nil {
		return nil
	}
	var exitErr *app.ExitError
	if errors.As(err, &exitErr) && exitErr.Code == 0 {
		return nil
	}
	return err
}
