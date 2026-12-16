//go:build ignore

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	image573 = "yubikey5c-nfc-5-7-3-public@1"
	image543 = "yubikey5c-nfc-5-4-3-public@1"
	testSlot = 0x82
)

type testCard struct {
	piv.Card
	t            *testing.T
	active       bool
	begins, ends int
	commands     []*iso7816.Command
	replies      [][]byte
	before       func(*iso7816.Command) ([]byte, error)
}

func (c *testCard) DirectAPDUResponses(transport any) bool { return c == transport }

func (c *testCard) Begin() error {
	c.begins++
	c.active = true
	return c.Card.Begin()
}

func (c *testCard) End() error {
	c.ends++
	c.active = false
	return c.Card.End()
}

func (c *testCard) Transmit(raw []byte) ([]byte, error) {
	if !c.active {
		c.t.Fatal("APDU outside qualification transaction")
	}
	cmd, err := iso7816.ParseCommand(raw)
	if err != nil {
		c.t.Fatal(err)
	}
	c.commands = append(c.commands, cmd)
	if c.before != nil {
		response, err := c.before(cmd)
		if response != nil || err != nil {
			return response, err
		}
	}
	res, err := c.Card.Transmit(raw)
	if err == nil && len(res) > 2 {
		c.replies = append(c.replies, bytes.Clone(res[:len(res)-2]))
	}
	return res, err
}

func (c *testCard) count(ins byte) int {
	count := 0
	for _, cmd := range c.commands {
		if cmd.Ins == ins {
			count++
		}
	}
	return count
}

func newCard(t *testing.T, name string) (*testCard, *sim.Device, *sim.Credentials) {
	t.Helper()
	image, err := catalog.Builtin().Image(name)
	if err != nil {
		t.Fatal(err)
	}
	kit, err := sim.NewTestCredentials(image)
	if err != nil {
		t.Fatal(err)
	}
	device, err := sim.Create(t.Context(), store.NewMemory(), "yk573-test", image, kit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	conn, err := device.Connect()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &testCard{Card: conn, t: t}, device, kit
}

func runTest(t *testing.T, card *testCard, trace *trace, write bool, key func() ([]byte, error)) event {
	t.Helper()
	out := qualifyCard(t.Context(), options{write: write, slot: testSlot}, card, trace, key)
	trace.record(out)
	if card.begins != 1 || card.ends != 1 || card.active {
		t.Fatalf("transaction counts = %d begin, %d end, active %t", card.begins, card.ends, card.active)
	}
	for _, cmd := range card.commands {
		switch cmd.Ins {
		case 0xa4, 0xfd, 0xf7, 0xf8, 0x03, 0x1d, 0xcb, 0xc0:
		case 0x87:
			if cmd.P2 != byte(piv.SlotManagement) {
				t.Fatal("GENERAL AUTHENTICATE outside the management reference")
			}
		case 0x47, 0xf6:
			if cmd.P2 != testSlot || cmd.Ins == 0xf6 && (cmd.P1 != 0xff || cmd.Le != -1 || len(cmd.Data) != 0) {
				t.Fatal("GENERATE or native DELETE has the wrong wire shape")
			}
			if cmd.Ins == 0x47 && (len(cmd.Data) != 5 || !bytes.Equal(cmd.Data[:4], []byte{0xac, 3, 0x80, 1})) {
				t.Fatal("GENERATE didn't use default policies")
			}
		default:
			t.Fatalf("unexpected command %02X", cmd.Ins)
		}
	}
	return out
}

func TestReadOnlyAndRedaction(t *testing.T) {
	card, device, kit := newCard(t, image573)
	var output bytes.Buffer
	out := runTest(t, card, &trace{encoder: json.NewEncoder(&output)}, false, func() ([]byte, error) {
		t.Fatal("passive mode requested credentials")
		return nil, nil
	})
	if out.Status != "completed" || card.count(0x87) != 0 || card.count(0x47) != 0 || card.count(0xf6) != 0 {
		t.Fatalf("passive outcome = %+v", out)
	}
	log := output.String()
	for _, want := range []string{`"header":"00F80000","lc":0,"le":256`, `"data_length":4`, `"status":"matched"`, `"attempts":{"max":3,"left":3}`, `"status":"ordinary_yubikey_5c_nfc"`, `"capability_mask":"0010"`} {
		if !strings.Contains(log, want) {
			t.Errorf("trace lacks %s", want)
		}
	}
	assertRedacted(t, log, card, device, kit)
}

func reportVersion(card *testCard, version [3]byte) {
	card.before = func(cmd *iso7816.Command) ([]byte, error) {
		var data []byte
		switch {
		case cmd.Ins == 0xfd:
			data = append(data, version[:]...)
		case cmd.Ins == 0x03:
			data = append(data, version[:]...)
			data = append(data, 0, 0, 0)
		case cmd.Ins == 0xa4 && bytes.Equal(cmd.Data, managementAID):
			if _, err := card.Card.Transmit(cmd.Bytes()); err != nil {
				return nil, err
			}
			data = fmt.Appendf(data, "YubiKey 5C NFC %d.%d.%d", version[0], version[1], version[2])
		case cmd.Ins == 0x1d:
			fields := []byte{0x01, 1, 0x10, 0x04, 1, 3, 0x0d, 1, 0x10, 0x05, 3}
			data = append([]byte{byte(len(fields) + len(version))}, fields...)
			data = append(data, version[:]...)
		default:
			return nil, nil
		}
		return append(data, 0x90, 0), nil
	}
}

func TestQualificationAcceptsPIVVersionRange(t *testing.T) {
	for _, tc := range []struct {
		version [3]byte
		want    string
	}{
		{[3]byte{5, 7, 0}, "5.7.0"},
		{[3]byte{5, 7, 4}, "5.7.4"},
		{[3]byte{5, 8, 1}, "5.8.1"},
		{[3]byte{7, 0, 0}, "7.0.0"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			card, _, _ := newCard(t, image573)
			reportVersion(card, tc.version)
			var output bytes.Buffer
			out := runTest(t, card, &trace{encoder: json.NewEncoder(&output)}, false, nil)
			if out.Status != "completed" || out.Version != tc.want {
				t.Fatalf("qualification outcome = %+v", out)
			}
			versions := make(map[string]string)
			for line := range strings.SplitSeq(strings.TrimSpace(output.String()), "\n") {
				var entry event
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					t.Fatal(err)
				}
				if entry.Type == "observation" && entry.Version != "" {
					versions[entry.Stage] = entry.Version
				}
				if entry.Type == "outcome" {
					versions["outcome"] = entry.Version
				}
			}
			for _, stage := range []string{"piv-version", "otp-status", "management-version-tag", "management-version", "management-select-version", "outcome"} {
				if versions[stage] != tc.want {
					t.Errorf("trace %s version = %q, want %q", stage, versions[stage], tc.want)
				}
			}
		})
	}
}

func assertRedacted(t *testing.T, log string, card *testCard, device *sim.Device, kit *sim.Credentials) {
	t.Helper()
	for _, value := range []string{kit.PIN(), kit.PUK(), fmt.Sprint(device.Info().Serial), device.Info().ReaderName, device.Info().ReaderID, fmt.Sprintf("%08x", device.Info().Serial)} {
		if value != "" && strings.Contains(strings.ToLower(log), strings.ToLower(value)) {
			t.Fatal("trace contains an identifier or credential")
		}
	}
	// Check both encodings often used by APDU dumps, including raw management
	// challenge/answer and public-key fragments observed by the test transport.
	rawData := append([][]byte{kit.MGM()}, card.replies...)
	for _, cmd := range card.commands {
		if cmd.Ins == 0x87 {
			rawData = append(rawData, cmd.Data)
		}
	}
	for _, raw := range rawData {
		if len(raw) >= 8 && (strings.Contains(strings.ToLower(log), hex.EncodeToString(raw)) ||
			strings.Contains(log, base64.StdEncoding.EncodeToString(raw))) {
			t.Fatal("trace contains an APDU payload or secret")
		}
	}
}

func TestWriteGuardRefusesDiscrepanciesBeforeAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name, image, stage string
		intercept          func(*iso7816.Command) ([]byte, error)
	}{
		{name: "version below 5.7", image: image543, stage: "piv-version"},
		{name: "OTP version mismatch", image: image573, stage: "otp-status", intercept: func(cmd *iso7816.Command) ([]byte, error) {
			if cmd.Ins == 0x03 {
				return []byte{5, 7, 4, 0, 0, 0, 0x90, 0}, nil
			}
			return nil, nil
		}},
		{name: "Management version mismatch", image: image573, stage: "management-identity", intercept: func(cmd *iso7816.Command) ([]byte, error) {
			if cmd.Ins == 0x1d {
				return []byte{14, 0x01, 1, 0x10, 0x04, 1, 3, 0x0d, 1, 0x10, 0x05, 3, 5, 7, 4, 0x90, 0}, nil
			}
			return nil, nil
		}},
		{name: "serial mismatch", image: image573, stage: "serial-comparison", intercept: func(cmd *iso7816.Command) ([]byte, error) {
			if cmd.Ins == 0xf8 {
				return []byte{0, 0, 0, 0, 0x90, 0}, nil
			}
			return nil, nil
		}},
		{name: "duplicate form factor", image: image573, stage: "management-config", intercept: func(cmd *iso7816.Command) ([]byte, error) {
			if cmd.Ins == 0x1d {
				return []byte{6, 4, 1, 3, 4, 1, 3, 0x90, 0}, nil
			}
			return nil, nil
		}},
		{name: "FIPS capable", image: image573, stage: "management-identity", intercept: func(cmd *iso7816.Command) ([]byte, error) {
			if cmd.Ins == 0x1d {
				return []byte{
					17,
					0x01, 1, 0x10, // USB PIV supported.
					0x04, 1, 3, // USB-C keychain.
					0x05, 3, 5, 7, 3,
					0x0d, 1, 0x10, // NFC PIV supported.
					0x14, 1, 2, // PIV FIPS capability.
					0x90, 0,
				}, nil
			}
			return nil, nil
		}},
		{name: "populated private key", image: image573, stage: "initial-slot-check-metadata", intercept: func(cmd *iso7816.Command) ([]byte, error) {
			if cmd.Ins == 0xf7 && cmd.P2 == testSlot {
				return []byte{1, 1, piv.AlgECCP256, 0x90, 0}, nil
			}
			return nil, nil
		}},
		{name: "populated certificate", image: image573, stage: "initial-slot-check-certificate", intercept: func(cmd *iso7816.Command) ([]byte, error) {
			if cmd.Ins == 0xcb && bytes.Equal(cmd.Data, []byte{0x5c, 3, 0x5f, 0xc1, 0x0d}) {
				return []byte{0x53, 0, 0x90, 0}, nil
			}
			return nil, nil
		}},
		{name: "populated standalone public key", image: image573, stage: "initial-slot-check-standalone-public-key", intercept: func(cmd *iso7816.Command) ([]byte, error) {
			if cmd.Ins == 0xcb && bytes.Equal(cmd.Data, []byte{0x5c, 3, 0x5f, 0xff, testSlot}) {
				return []byte{0x61, 0x10}, nil
			}
			return nil, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, _, _ := newCard(t, tc.image)
			card.before = tc.intercept
			var output bytes.Buffer
			out := runTest(t, card, &trace{encoder: json.NewEncoder(&output)}, true, func() ([]byte, error) {
				t.Fatal("failed guards requested credentials")
				return nil, nil
			})
			if out.Status != "failed" || out.Stage != tc.stage || out.TemporaryKey != noKey ||
				card.count(0x87) != 0 || card.count(0x47) != 0 || card.count(0xf6) != 0 {
				t.Fatalf("guard outcome = %+v", out)
			}
			if tc.image == image543 && (out.Reason != "version_below_minimum" || out.Version != "5.4.3") {
				t.Fatalf("below-minimum version missing from outcome: %+v", out)
			}
			if !strings.Contains(output.String(), `"stage":"piv-restore-after-management"`) {
				t.Fatal("partial passive trace did not include Management inspection and restore")
			}
		})
	}
}

func TestWriteLifecycle(t *testing.T) {
	card, device, kit := newCard(t, image573)
	reportVersion(card, [3]byte{5, 7, 4})
	var output bytes.Buffer
	out := runTest(t, card, &trace{encoder: json.NewEncoder(&output)}, true, func() ([]byte, error) {
		return kit.MGM(), nil
	})
	if out.Status != "completed" || out.Version != "5.7.4" || out.TemporaryKey != noKey ||
		card.count(0x87) != 2 || card.count(0x47) != 4 || card.count(0xf6) != 4 {
		t.Fatalf("write outcome = %+v (auth/generate/delete %d/%d/%d)", out, card.count(0x87), card.count(0x47), card.count(0xf6))
	}
	log := output.String()
	if strings.Count(log, `"status":"generated_and_deleted"`) != 4 || !strings.Contains(log, `"stage":"generate","header":"00C00000"`) {
		t.Fatal("trace lost write observations or RSA GET RESPONSE frames")
	}
	assertRedacted(t, log, card, device, kit)
}

func TestWriteUncertainResponseStopsWithoutDeleting(t *testing.T) {
	card, device, kit := newCard(t, image573)
	if err := device.InjectFault(sim.Fault{Class: sim.CommandGenerateKey, Point: sim.FaultDropAfterCommit, Occurrence: 1}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	out := runTest(t, card, &trace{encoder: json.NewEncoder(&output)}, true, func() ([]byte, error) {
		return kit.MGM(), nil
	})
	if out.Status != "failed" || out.Stage != "generate" || out.TemporaryKey != possibleKey ||
		card.count(0x47) != 1 || card.count(0xf6) != 0 {
		t.Fatalf("uncertain ownership outcome = %+v", out)
	}
}

func TestUnsupportedGenerationRequiresProvenEmptySlot(t *testing.T) {
	for _, test := range []struct {
		name, wantStatus, wantTemporaryKey string
		writes, deletes                    int
		uncertainSlot                      bool
	}{
		{"direct refusal", "completed_with_unsupported", noKey, 4, 3, false},
		{"direct refusal with uncertain slot", "failed", possibleKey, 1, 0, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			card, _, kit := newCard(t, image573)
			refused := false
			card.before = func(cmd *iso7816.Command) ([]byte, error) {
				if cmd.Ins == 0x47 && !refused {
					refused = true
					return []byte{0x6a, 0x80}, nil
				}
				if refused && test.uncertainSlot && cmd.Ins == 0xf7 && cmd.P2 == testSlot {
					return []byte{0xff, 0x6a, 0x88}, nil
				}
				return nil, nil
			}
			out := runTest(t, card, &trace{encoder: json.NewEncoder(&bytes.Buffer{})}, true, func() ([]byte, error) {
				return kit.MGM(), nil
			})
			if out.Status != test.wantStatus || out.TemporaryKey != test.wantTemporaryKey ||
				card.count(0x47) != test.writes || card.count(0xf6) != test.deletes {
				t.Fatalf("refusal outcome = %+v, generate/delete %d/%d", out, card.count(0x47), card.count(0xf6))
			}
		})
	}
}

func TestNativeDeleteRejectionStopsWithConfirmedTemporaryKey(t *testing.T) {
	card, _, kit := newCard(t, image573)
	card.before = func(cmd *iso7816.Command) ([]byte, error) {
		if cmd.Ins == 0xf6 {
			return []byte{0x6d, 0}, nil
		}
		return nil, nil
	}
	out := runTest(t, card, &trace{encoder: json.NewEncoder(&bytes.Buffer{})}, true, func() ([]byte, error) {
		return kit.MGM(), nil
	})
	if out.Status != "failed" || out.Stage != "native-delete" || out.TemporaryKey != confirmedKey ||
		card.count(0x47) != 1 || card.count(0xf6) != 1 {
		t.Fatalf("delete refusal outcome = %+v, generate/delete %d/%d", out, card.count(0x47), card.count(0xf6))
	}
}

func TestReadErrorStillRestoresPIV(t *testing.T) {
	card, _, _ := newCard(t, image573)
	const privateDiagnostic = "never echo device error diagnost1c"
	card.before = func(cmd *iso7816.Command) ([]byte, error) {
		if cmd.Ins == 0x1d {
			return nil, errors.New(privateDiagnostic)
		}
		return nil, nil
	}
	var output bytes.Buffer
	out := runTest(t, card, &trace{encoder: json.NewEncoder(&output)}, false, nil)
	if out.Status != "failed" || out.Stage != "management-config" || strings.Contains(output.String(), privateDiagnostic) {
		t.Fatalf("config exchange outcome = %+v", out)
	}
	last := card.commands[len(card.commands)-1]
	if last.Ins != 0xa4 || !bytes.Equal(last.Data, pivAID) {
		t.Fatal("PIV was not restored after the read error")
	}
}

type failOnRecord struct {
	pattern string
}

func (w failOnRecord) Write(data []byte) (int, error) {
	if bytes.Contains(data, []byte(w.pattern)) {
		return 0, errors.New("simulated trace write failure")
	}
	return len(data), nil
}

func TestTraceFailureGatesWritesAndPermitsOwnedCleanup(t *testing.T) {
	for _, tc := range []struct {
		pattern        string
		generateDelete int
	}{
		{pattern: `"stage":"generate","status":"pending"`},
		{pattern: `"stage":"generate","header":"00470082"`, generateDelete: 1},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			card, _, kit := newCard(t, image573)
			out := runTest(t, card, &trace{encoder: json.NewEncoder(failOnRecord{tc.pattern})}, true, func() ([]byte, error) {
				return kit.MGM(), nil
			})
			if out.Status != "failed" || out.Stage != "trace" || out.TemporaryKey != noKey ||
				card.count(0x47) != tc.generateDelete || card.count(0xf6) != tc.generateDelete {
				t.Fatalf("trace error outcome = %+v, generate/delete %d/%d", out, card.count(0x47), card.count(0xf6))
			}
		})
	}
}

func TestExistingTraceIsNeverOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trace.jsonl")
	const original = "existing contents"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if code := command([]string{"--reader", "unavailable", "--out", path}, &output, &output); code != 1 {
		t.Fatalf("existing trace exit = %d", code)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != original {
		t.Fatal("existing trace was touched")
	}
}
