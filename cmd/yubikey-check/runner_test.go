package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	q "github.com/PeculiarVentures/piv-go/internal/qualification"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func newTestRunner(t *testing.T, stage string) *runner {
	t.Helper()
	return testFirmware(t, stage, "5.7.4")
}
func testFirmware(t *testing.T, stage, firmware string) *runner {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "evidence")
	b, err := q.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	opt := options{stage: stage, primary: 0x9a, retired: 0x95, firmware: firmware, confirmReset: stage == "S6", out: dir}
	r := newRunner(t.Context(), opt, io.Discard, b)
	t.Cleanup(func() {
		if err := r.close(); err != nil {
			t.Error(err)
		}
		if err := b.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := r.start(); err != nil {
		t.Fatal(err)
	}
	r.stage = "S0"
	if err := r.runCase("inventory", 0, 0, r.inventory); err != nil {
		t.Fatalf("inventory: %v (%+v)", err, r.rows)
	}
	r.stage = stage
	r.active = stage != "S0"
	return r
}
func TestInventory(t *testing.T) {
	for _, fw := range []string{"5.7.4", "5.7.3"} {
		t.Run(fw, func(t *testing.T) { testFirmware(t, "S0", fw) })
	}
}

func TestOptionsRequireExplicitPhysicalWritesAndReset(t *testing.T) {
	for _, args := range [][]string{
		{"--reader", "test", "--stage", "S1"},
		{"--reader", "test", "--stage", "ALL", "--allow-write", "--serial", "1"},
		{"--serial", "20"}, {"--interactive", "--reader", "test"},
		{"--stage", "S6"}, {"--stage", "ALL", "--confirm-reset"},
		{"--primary", "F9"}, {"--retired", "9B"}, {"--firmware", "6.0.0"},
	} {
		if _, err := parseOptions(append(args, "--out", "new"), io.Discard); err == nil {
			t.Errorf("accepted unsafe options %v", args)
		}
	}
	for _, tc := range []struct {
		args  []string
		stage string
	}{
		{nil, "S0"}, {[]string{"--interactive"}, "ALL"}, {[]string{"--interactive", "--stage", "S6", "--confirm-reset"}, "S6"},
	} {
		opts, err := parseOptions(append(tc.args, "--out", "new"), io.Discard)
		if err != nil || opts.stage != tc.stage {
			t.Fatalf("options %v: %v", tc.args, err)
		}
	}
}

func TestPreflightStopsAndReportsOutstandingCases(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	b, err := q.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	opt := options{stage: "ALL", primary: 0x9a, retired: 0x95, firmware: "5.7.4", serial: 0xffffffff}
	r := newRunner(t.Context(), opt, io.Discard, b)
	defer r.close()
	if err := r.execute(); !errors.Is(err, errIdentity) {
		t.Fatalf("wrong card: %v", err)
	}
	m := q.NewManifest("YubiKey", opt.stage, "STOPPED", "IDENTITY", r.source(), r.rows)
	if r.active || m.Selected != 73 || m.Failed != 1 || m.NotRun != 72 || m.ActualMGM != 0 {
		t.Fatalf("unexpected plan %+v", m)
	}
	for _, row := range r.rows {
		if row.Stage == "MOVE" || row.Stage == "S6" {
			t.Fatal("separate stage entered ALL")
		}
	}
}

func TestTransportGuardRejectsUnownedAndUnselectedWrites(t *testing.T) {
	r := newTestRunner(t, "S1")
	r.mutation = r.primary
	for _, cmd := range []iso7816.Command{
		{Ins: 0xf6, P1: 0xff, P2: byte(r.primary)},
		{Ins: 0xf6, P1: 0xff, P2: 0xf9},
		{Ins: 0x47, P2: 0x9d}, {Ins: 0xfe, P2: 0xf9}, {Ins: 0xff}, {Ins: 0xfa, P1: 4, P2: 5}, {Ins: 0xfb},
		{Ins: 0xdb, P1: 0x3f, P2: 0xff, Data: []byte{0x5c, 3, 0x5f, 0xc1, 0x0a, 0x53, 0}},
	} {
		if r.wire.allowed(&cmd) {
			t.Fatalf("allowed %02X/%02X", cmd.Ins, cmd.P2)
		}
	}
	for _, state := range []string{"inactive", "unidentified", "inventory"} {
		r.active = state != "inactive"
		r.wire.identified = state != "unidentified"
		if state == "inventory" {
			r.stage = "S0"
		}
		if r.wire.allowed(&iso7816.Command{Ins: 0x47, P2: byte(r.primary)}) {
			t.Fatalf("write allowed when %s", state)
		}
	}
}

func TestOccupiedSlotNeverOverwrittenOrDeleted(t *testing.T) {
	r := newTestRunner(t, "S2")
	err := r.runCase("existing", r.primary, piv.AlgECCP256, func() error {
		key, err := r.createKey(r.primary, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, false)
		if err != nil {
			return err
		}
		// Treat this key as material present before the run.
		delete(r.owned, r.primary)
		if _, err := r.createKey(r.primary, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, false); !errors.Is(err, errOccupied) {
			t.Fatalf("replacement: %v", err)
		}
		if err := r.deleteKey(r.primary); !errors.Is(err, errPolicy) {
			t.Fatalf("deletion: %v", err)
		}
		return r.verifyKey(r.primary, key, 1)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLostGenerationResponseStopsWithoutRetryOrCleanup(t *testing.T) {
	r := newTestRunner(t, "S2")
	if err := r.device.InjectFault(sim.Fault{Class: sim.CommandGenerateKey, Point: sim.FaultDropAfterCommit, Occurrence: 1}); err != nil {
		t.Fatal(err)
	}
	err := r.runCase("lost", r.primary, piv.AlgECCP256, func() error {
		_, err := r.createKey(r.primary, piv.AlgECCP256, piv.PinPolicyOnce, piv.TouchPolicyNever, false)
		return err
	})
	if err == nil || r.stopped == nil || !r.pending[r.primary] || r.rows[1].Remaining != "POSSIBLE" {
		t.Fatalf("missing residue after %v: %+v", err, r.rows)
	}
	if err := r.reconnect(true); err == nil {
		t.Fatal("resumed after uncertain write")
	}
	data, err := os.ReadFile(filepath.Join(r.opt.out, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(data, []byte(`"header":"0047009A"`)) != 1 || bytes.Contains(data, []byte(`"header":"00F6`)) {
		t.Fatal("expected one generation and no deletion")
	}
}

func TestSelectCaptureAndRedaction(t *testing.T) {
	r := newTestRunner(t, "S1")
	if err := r.diagnosticsStage(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(r.opt.out, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, hexAID := range []string{"A000000308", "A000000308000010000100", "A000000527", "A0000005272001"} {
		for _, suffix := range []string{"", "00"} {
			wire := fmt.Sprintf("00A40400%02X%s%s", len(hexAID)/2, hexAID, suffix)
			want := fmt.Sprintf(`"select_apdu":"%s"`, wire)
			seen := false
			for _, line := range bytes.Split(data, []byte{10}) {
				if bytes.Contains(line, []byte(want)) && bytes.Contains(line, []byte(`"frame":1,`)) {
					seen = true
					break
				}
			}
			if !seen {
				t.Errorf("missing fresh SELECT %s", wire)
			}
		}
	}
	for _, value := range []string{fmt.Sprintf("%X", r.pin), fmt.Sprintf("%X", r.mgm), fmt.Sprintf("%08X", r.serial), fmt.Sprintf("%d", r.serial)} {
		if bytes.Contains(data, []byte(value)) {
			t.Error("credential or serial in events")
		}
	}
}
