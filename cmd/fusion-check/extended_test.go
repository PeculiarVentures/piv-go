package main

import (
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestExtendedCaseIDsAndGates(t *testing.T) {
	seen := map[string]bool{}
	for _, tc := range qualificationPlan() {
		if seen[tc.id()] {
			t.Fatalf("duplicate %s", tc.id())
		}
		seen[tc.id()] = true
	}
	for _, args := range [][]string{
		{"--stage", "S12", "--out", "new"},
		{"--stage", "S1", "--confirm-reset", "--out", "new"},
		{"--stage", "S11", "--simulate-response-loss", "--reader", "x", "--out", "new"},
		{"--stage", "S11", "--simulate-response-loss", "--slots", "9C,9D", "--out", "new"},
		{"--stage", "S12", "--confirm-reset", "--out", "new", "--slots", "9A"},
	} {
		if _, err := parseOptions(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
func TestExtendedAgreement(t *testing.T) {
	for _, generate := range []bool{false, true} {
		for _, alg := range []algorithm{p256, p384} {
			t.Run(alg.name+map[bool]string{false: "-imported", true: "-generated"}[generate], func(t *testing.T) {
				_, cfg := lifecycleFixture(t)
				tc := caseFor("S8", piv.SlotKeyManagement, alg)
				tc.Mode = "agreement"
				tc.Generate = generate
				res, err := runCase(cfg, tc)
				if err != nil {
					t.Fatalf("%+v %v", res, err)
				}
				if (res.Agreement != pass && res.Agreement != "REJECTED") || res.Cleanup != pass || res.Remaining != "NONE" {
					t.Fatalf("%+v", res)
				}
			})
		}
	}
}
func TestExtendedInterruptedImport(t *testing.T) {
	for _, cutoff := range []int{1, 6, 7, 8} {
		t.Run(string(rune('0'+cutoff)), func(t *testing.T) {
			_, cfg := lifecycleFixture(t)
			tc := caseFor("S9", 0x95, p256)
			tc.Mode = "interrupt"
			tc.StopAfter = cutoff
			res, err := runCase(cfg, tc)
			if err != nil {
				t.Fatalf("%+v %v", res, err)
			}
			if res.Cleanup != pass || res.Remaining != "NONE" {
				t.Fatalf("%+v", res)
			}
		})
	}
}
func TestExtendedDirectGeneration(t *testing.T) {
	_, cfg := lifecycleFixture(t)
	tc := caseFor("S10", 0x95, p256)
	tc.Mode = "direct-generate"
	tc.Generate = true
	res, err := runCase(cfg, tc)
	// A direct retired GENERATE may be unmodeled by the current simulator. A
	// hardware qualification must record that separately from a card refusal.
	if err != nil && res.Failure != "UNMODELED" {
		t.Fatalf("%+v %v", res, err)
	}
}
func TestExtendedRSARecovery(t *testing.T) {
	device, cfg := lifecycleFixture(t)
	if err := device.InjectFault(sim.Fault{Class: sim.CommandGenerateKey, Point: sim.FaultDropAfterCommit, Occurrence: 1}); err != nil {
		t.Fatal(err)
	}
	tc := caseFor("S11", 0x9D, rsa2048)
	tc.Mode = "recovery"
	tc.Generate = true
	res, err := runCase(cfg, tc)
	if err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if res.Signature != "UNVERIFIED" || res.Remaining != "NONE" || res.Cleanup != pass {
		t.Fatalf("%+v", res)
	}
}
func TestExtendedFullReset(t *testing.T) {
	device, cfg := lifecycleFixture(t)
	conn, err := device.Connect()
	if err != nil {
		t.Fatal(err)
	}
	client := piv.NewClient(conn)
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	adapter := safenet.NewAdapter()
	session := adapters.NewSession(client, adapters.WithReaderName(cfg.Reader), adapters.WithManagementCredentials(piv.AlgAES128, cfg.Cred.MGM))
	for _, slot := range []piv.Slot{0x9A, 0x95} {
		key, e := newSyntheticKey(piv.AlgECCP256)
		if e != nil {
			t.Fatal(e)
		}
		if e = adapter.ImportKey(session, slot, piv.AlgECCP256, key, 0, 0); e != nil {
			t.Fatal(e)
		}
	}
	_ = conn.Close()
	res, err := runCase(cfg, testCase{Stage: "S12", Mode: "reset-token"})
	if err != nil {
		t.Fatalf("%+v %v", res, err)
	}
	if res.Cleanup != pass || res.Remaining != "NONE" {
		t.Fatalf("%+v", res)
	}
}

type preparationLossCard struct {
	piv.Card
	lost *bool
}

func (c *preparationLossCard) DirectAPDUResponses(transport any) bool {
	base, ok := c.Card.(piv.DirectAPDUCard)
	return transport == c && ok && base.DirectAPDUResponses(c.Card)
}
func (c *preparationLossCard) Transmit(raw []byte) ([]byte, error) {
	reply, err := c.Card.Transmit(raw)
	if err == nil && len(raw) > 1 && raw[1] == 0xdb && !*c.lost {
		*c.lost = true
		return nil, errors.New("synthetic preparation response loss")
	}
	return reply, err
}
func TestRecoveryDoesNotProbeAfterPreparationLoss(t *testing.T) {
	device, cfg := lifecycleFixture(t)
	baseOpen := cfg.Open
	lost := false
	cfg.Open = func() (piv.Card, error) {
		card, err := baseOpen()
		if err != nil {
			return nil, err
		}
		return &preparationLossCard{Card: card, lost: &lost}, nil
	}
	tc := caseFor("S11", 0x9D, rsa2048)
	tc.Generate = true
	tc.Mode = "recovery"
	res, err := runCase(cfg, tc)
	if err == nil || res.Failure != "TRANSPORT" || !lost {
		t.Fatalf("%+v %v", res, err)
	}
	for _, e := range device.Events() {
		if e.Class == sim.CommandSign || e.Class == sim.CommandGenerateKey {
			t.Fatal("preparation loss led to generation or a signing probe")
		}
	}
}

func TestResetGuardRestrictsCredentialAndPrivateClears(t *testing.T) {
	g := &guard{tc: testCase{Mode: "reset-token"}, name: "reset-token", active: true, piv: true, admin: true, mgmOK: true, writesTried: map[guardWriteKey]bool{}}
	for _, tag := range []uint{0xff8180, 0xff8181, 0xff9004, 0xff840e, 0x123456} {
		cmd := &iso7816.Command{Ins: 0xdb, P1: 0x3f, P2: 0xff, Data: append(iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(tag)), iso7816.EncodeTLV(0x7f48, nil)...), Le: 256}
		if _, ok := g.allowReset(cmd); ok {
			t.Fatalf("permitted clearing %X", tag)
		}
	}
}

func TestInterruptedRSAStopsBeforeFirstChainedFrame(t *testing.T) {
	device, cfg := lifecycleFixture(t)
	tc := caseFor("S9", 0x95, rsa3072)
	tc.Mode = "interrupt"
	tc.StopAfter = 5
	var stopped bool
	cfg.Emit = func(kind string, data any) error {
		if e, ok := data.(guardEvent); ok && e.Result == "planned-interruption-not-transmitted" {
			stopped = true
		}
		return nil
	}
	res, err := runCase(cfg, tc)
	if err != nil || !stopped || res.Cleanup != pass {
		t.Fatalf("%+v %v stopped=%v", res, err, stopped)
	}
	for _, e := range device.Events() {
		if e.Class == sim.CommandPutData && e.Header != nil && e.Header.CLA == 0x10 {
			t.Fatal("the first frame of the interrupted component reached the card")
		}
	}
}

func TestFusionHostPolicyBeforeDirectGeneration(t *testing.T) {
	_, cfg := lifecycleFixture(t)
	r := &lifecycle{cfg: cfg, adapter: safenet.NewAdapter()}
	for _, tc := range qualificationPlan() {
		if tc.Stage != "S10" {
			continue
		}
		r.tc = tc
		want := "host-supported"
		switch {
		case tc.Alg == piv.AlgRSA1024:
			want = "host-refused-algorithm"
		case piv.IsRetiredSlot(tc.Slot):
			want = "host-refused-before-transmission"
		}
		if got := r.managedGenerationStatus(); got != want {
			t.Fatalf("%s: got %s, want %s", tc.id(), got, want)
		}
	}
}
