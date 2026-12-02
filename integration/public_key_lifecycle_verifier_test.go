package integration_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/piv"
)

func preflightLifecycleVerifier(fusion bool, tool, reader string, slot piv.Slot, output string, run func(string, []string) error) (string, []string, error) {
	probeArgs, readArgs, err := lifecycleVerifierArgs(fusion, reader, slot, output)
	if err != nil {
		return "", nil, err
	}
	if tool == "" {
		if fusion {
			return "", nil, errors.New("PIV_TEST_SAFENET_VERIFIER must name an independent verifier qualified to read standard PIV objects on SafeNet Fusion")
		}
		tool = "yubico-piv-tool"
	}
	path, err := exec.LookPath(tool)
	if err != nil {
		return "", nil, err
	}
	if fusion && isYubicoPIVTool(path) {
		return "", nil, errors.New("SafeNet requires an independent verifier that supports Fusion PIV selection")
	}
	if !fusion {
		if err := run(path, append(readArgs, "--help")); err != nil {
			return "", nil, fmt.Errorf("validate certificate read arguments: %w", err)
		}
	}
	if err := run(path, probeArgs); err != nil {
		return "", nil, fmt.Errorf("read-only verifier probe: %w", err)
	}
	return path, readArgs, nil
}

func executeLifecycleVerifier(tool string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if output, err := exec.CommandContext(ctx, tool, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, output)
	}
	return nil
}

func lifecycleVerifierArgs(fusion bool, reader string, slot piv.Slot, output string) (probe, read []string, err error) {
	switch slot {
	case piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth:
	default:
		return nil, nil, fmt.Errorf("only primary disposable slots are allowed, got %s", slot)
	}
	if reader == "" || output == "" {
		return nil, nil, fmt.Errorf("certificate verification requires an exact reader and an output file")
	}
	slotArg := fmt.Sprintf("%02x", byte(slot))
	if fusion {
		return []string{"probe", "--reader", reader, "--slot", slotArg},
			[]string{"read-certificate", "--reader", reader, "--slot", slotArg, "--output", output}, nil
	}
	// libykpiv uses @ to select the exact PC/SC reader.
	return []string{"-r", "@" + reader, "-a", "status"},
		[]string{"-r", "@" + reader, "-a", "read-certificate", "-s", slotArg, "-o", output}, nil
}

func isYubicoPIVTool(path string) bool {
	isYubicoBinary := func(candidate string) bool {
		name := strings.ToLower(filepath.Base(candidate))
		return strings.TrimSuffix(name, ".exe") == "yubico-piv-tool"
	}
	if isYubicoBinary(path) {
		return true
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && isYubicoBinary(resolved)
}

func lifecycleYubiKeySerialMatches(serial []byte, expected string) bool {
	return len(serial) == 4 && strconv.FormatUint(uint64(binary.BigEndian.Uint32(serial)), 10) == expected
}

func TestLifecycleVerifierArguments(t *testing.T) {
	const reader, output = "Reader with spaces", "/tmp/certificate with spaces.pem"
	for _, tc := range []struct {
		name   string
		fusion bool
		probe  []string
		read   []string
	}{
		{"YubiKey", false, []string{"-r", "@" + reader, "-a", "status"}, []string{"-r", "@" + reader, "-a", "read-certificate", "-s", "9c", "-o", output}},
		{"SafeNet", true, []string{"probe", "--reader", reader, "--slot", "9c"}, []string{"read-certificate", "--reader", reader, "--slot", "9c", "--output", output}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe, read, err := lifecycleVerifierArgs(tc.fusion, reader, piv.SlotSignature, output)
			if err != nil || !slices.Equal(probe, tc.probe) || !slices.Equal(read, tc.read) {
				t.Fatalf("probe=%q read=%q error=%v", probe, read, err)
			}
		})
	}
	if _, _, err := lifecycleVerifierArgs(false, reader, 0xf9, output); err == nil {
		t.Fatal("attestation slot must be rejected")
	}
}

func TestLifecycleVerifierMustPassProbe(t *testing.T) {
	failed := errors.New("test verifier cannot read the standard object")
	const reader, output = "exact reader", "certificate.pem"
	toolsDir := t.TempDir()
	var executableSuffix string
	if runtime.GOOS == "windows" {
		executableSuffix = ".exe"
	}
	qualifiedName := filepath.Join(toolsDir, "independent-verifier"+executableSuffix)
	yubicoName := filepath.Join(toolsDir, "yubico-piv-tool"+executableSuffix)
	for _, path := range []string{qualifiedName, yubicoName} {
		if err := os.WriteFile(path, nil, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name         string
		fusion       bool
		executable   string
		failure      string
		wantCommands []string
	}{
		{name: "missing SafeNet verifier", fusion: true, failure: "PIV_TEST_SAFENET_VERIFIER"},
		{name: "Yubico tool on Fusion", fusion: true, executable: yubicoName, failure: "supports Fusion"},
		{name: "SafeNet probe denied", fusion: true, executable: qualifiedName, failure: "read-only verifier probe", wantCommands: []string{"probe"}},
		{name: "YubiKey read arguments rejected", executable: yubicoName, failure: "validate certificate read arguments", wantCommands: []string{"--help"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var commands []string
			run := func(tool string, args []string) error {
				if tool != tc.executable {
					t.Fatalf("verifier = %q, want %q", tool, tc.executable)
				}
				if tc.fusion {
					commands = append(commands, args[0])
				} else {
					commands = append(commands, args[len(args)-1])
				}
				return failed
			}
			tool, read, err := preflightLifecycleVerifier(tc.fusion, tc.executable, reader, piv.SlotSignature, output, run)
			if err == nil || !strings.Contains(err.Error(), tc.failure) || tool != "" || read != nil || !slices.Equal(commands, tc.wantCommands) {
				t.Fatalf("preflight tool=%q read=%q error=%v commands=%q", tool, read, err, commands)
			}
		})
	}
}

func TestLifecycleYubiKeySerialMatchIsExact(t *testing.T) {
	serial := []byte{0x00, 0x00, 0x01, 0x02}
	if !lifecycleYubiKeySerialMatches(serial, "258") {
		t.Fatal("expected matching decimal serial")
	}
	if lifecycleYubiKeySerialMatches(serial, "0258") || lifecycleYubiKeySerialMatches(serial, "259") || lifecycleYubiKeySerialMatches(serial[1:], "258") {
		t.Fatal("expected mismatched serials to be rejected")
	}
}
