package main

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/internal/rsascheme"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type guardStub struct {
	calls  int
	begins int
	ends   int
	reply  func(*iso7816.Command) ([]byte, error)
}

func (c *guardStub) DirectAPDUResponses(transport any) bool { return transport == c }
func (c *guardStub) Begin() error                           { c.begins++; return nil }
func (c *guardStub) End() error                             { c.ends++; return nil }
func (c *guardStub) Close() error                           { return nil }
func (c *guardStub) Transmit(raw []byte) ([]byte, error) {
	c.calls++
	cmd, err := iso7816.ParseCommand(raw)
	if err != nil {
		return nil, err
	}
	if c.reply != nil {
		return c.reply(cmd)
	}
	return guardSuccess(cmd)
}

func guardSuccess(cmd *iso7816.Command) ([]byte, error) {
	reply := []byte{0x90, 0}
	if cmd.Ins == 0x87 && cmd.P2 == byte(piv.SlotManagement) && len(cmd.Data) == 4 {
		challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, bytes.Repeat([]byte{0xA5}, 16)))
		reply = append(challenge, reply...)
	}
	return reply, nil
}

func openGuardTest(t *testing.T, stub *guardStub, phase string, tc testCase, emit emitFunc) *guard {
	t.Helper()
	g := newGuard(stub, tc, emit)
	if err := g.Begin(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.End(); err != nil {
			t.Error(err)
		}
	})
	if err := piv.NewClient(g).Select(); err != nil {
		t.Fatal(err)
	}
	if err := g.phase(phase); err != nil {
		t.Fatal(err)
	}
	return g
}

func guardAssertBlock(t *testing.T, g *guard, stub *guardStub, cmd *iso7816.Command) {
	t.Helper()
	before := stub.calls
	if _, err := g.Transmit(cmd.Bytes()); !errors.Is(err, iso7816.ErrNotTransmitted) || !errors.Is(err, errGuardPolicy) {
		t.Fatalf("blocked command error = %v", err)
	}
	if !g.halted() || stub.calls != before {
		t.Fatalf("halted = %t, transmissions = %d (had %d)", g.halted(), stub.calls, before)
	}
	if err := piv.NewClient(g).Select(); !errors.Is(err, iso7816.ErrNotTransmitted) || stub.calls != before {
		t.Fatalf("traffic after rejection: %v", err)
	}
}

func TestGuardBlocksUnsafeAPDUsInReadPhase(t *testing.T) {
	for name, cmd := range map[string]*iso7816.Command{
		"PIN status":      {Ins: 0x20, P2: 0x80, Le: -1},
		"PUK":             {Ins: 0x20, P2: 0x81, Data: bytes.Repeat([]byte{0x30}, 8), Le: -1},
		"PUK metadata":    {Cla: 0x81, Ins: 0xCB, P1: 0x3F, P2: 0xFF, Data: []byte{0x4D, 3, 0xFF, 0x81, 0x81}, Le: 256},
		"secret change":   {Ins: 0x24, P2: 0x80, Le: -1},
		"reset retry":     {Ins: 0x2C, P2: 0x80, Le: -1},
		"reset token":     {Ins: 0xFB, Le: -1},
		"management auth": {Ins: 0x87, P1: piv.AlgAES128, P2: 0x9B, Data: []byte{0x7C, 2, 0x81, 0}, Le: 256},
		"foreign select":  {Ins: 0xA4, P1: 4, Data: []byte{0xA0, 0, 1}, Le: 256},
		"stale response":  {Ins: 0xC0, Le: 256},
	} {
		t.Run(name, func(t *testing.T) {
			stub := &guardStub{}
			g := openGuardTest(t, stub, "read", testCase{}, nil)
			_, err := g.Transmit((&iso7816.Command{Cla: 1, Ins: 0xA4, P1: 4, Data: guardAdminAID, Le: -1}).Bytes())
			if err != nil {
				t.Fatal(err)
			}
			guardAssertBlock(t, g, stub, cmd)
		})
	}
}

func TestGuardStopsAfterWrongMGMAndRedactsCredentials(t *testing.T) {
	stub := &guardStub{reply: func(cmd *iso7816.Command) ([]byte, error) {
		if cmd.Ins == 0x87 && len(cmd.Data) != 4 {
			return []byte{0x63, 0xC1}, nil
		}
		return guardSuccess(cmd)
	}}
	var events []guardEvent
	emit := func(kind string, data any) error {
		if kind != "apdu" {
			t.Fatalf("event kind = %s", kind)
		}
		events = append(events, data.(guardEvent))
		return nil
	}
	g := openGuardTest(t, stub, "import", testCase{Slot: 0x83, Alg: piv.AlgRSA3072}, emit)
	client := piv.NewClient(g)
	key := []byte("synthetic-key-OK")
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, key); err == nil {
		t.Fatal("failed authentication reported as success")
	}
	before := stub.calls
	if !g.halted() || !g.authRejected() || g.authCount() != 1 {
		t.Fatalf("halted = %t, authenticating exchanges = %d", g.halted(), g.authCount())
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, key); !errors.Is(err, iso7816.ErrNotTransmitted) || stub.calls != before {
		t.Fatalf("repeated authentication reached card: %v", err)
	}
	if err := g.phase("read"); !errors.Is(err, errGuardPolicy) {
		t.Fatalf("phase cleared stop latch: %v", err)
	}
	want := []string{"begin", "select-piv", "mgm-challenge", "mgm-response"}
	if len(events) != len(want) {
		t.Fatalf("event count = %d, expected %d", len(events), len(want))
	}
	for i, kind := range want {
		if events[i].Kind != kind {
			t.Fatalf("event %d = %s, expected %s", i, events[i].Kind, kind)
		}
	}
	for _, event := range events[2:] {
		raw, err := json.Marshal(event)
		if err != nil || event.APDU != nil || bytes.Contains(raw, key) || bytes.Contains(raw, []byte("63C1")) {
			t.Fatalf("unexpected authorization event: %s, %v", raw, err)
		}
	}
}

func TestGuardBindsMutationToAuthenticatedTarget(t *testing.T) {
	for _, tc := range []struct {
		name string
		tag  uint
		data []byte
	}{
		{"MGM write", 0xFF840B, []byte{0x53, 0}},
		{"neighbor", 0xFF900C, []byte{0x7F, 0x48, 0}},
		{"unexpected import", 0xFF900D, []byte{0x7F, 0x48, 5, 0x80, 1, piv.AlgECCP256, 0x90, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &guardStub{}
			g := openGuardTest(t, stub, "delete", testCase{Slot: 0x9D, Alg: piv.AlgECCP256}, nil)
			if err := piv.NewClient(g).AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, make([]byte, 16)); err != nil {
				t.Fatal(err)
			}
			data := append(iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(tc.tag)), tc.data...)
			guardAssertBlock(t, g, stub, &iso7816.Command{Ins: 0xDB, P1: 0x3F, P2: 0xFF, Data: data, Le: 256})
		})
	}
}

func TestGuardLossStopsBeforeAnotherAPDU(t *testing.T) {
	rawTransportError := errors.New("unsanitized native error")
	stub := &guardStub{reply: func(cmd *iso7816.Command) ([]byte, error) {
		if cmd.Ins == 0xDB {
			return nil, rawTransportError
		}
		return guardSuccess(cmd)
	}}
	g := openGuardTest(t, stub, "delete", testCase{Slot: 0x9D, Alg: piv.AlgECCP256}, nil)
	client := piv.NewClient(g)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if err := client.PutData(0xFF900D, []byte{0x7F, 0x48, 0}); !errors.Is(err, errGuardTransport) ||
		errors.Is(err, iso7816.ErrNotTransmitted) || errors.Is(err, rawTransportError) {
		t.Fatalf("lost write error = %v", err)
	}
	before := stub.calls
	if err := client.PutData(0xFF900D, []byte{0x7F, 0x49, 0}); !errors.Is(err, iso7816.ErrNotTransmitted) || stub.calls != before {
		t.Fatalf("subsequent write was not stopped: %v", err)
	}
}

func TestGuardPermitsOneSignatureWithSDKFraming(t *testing.T) {
	for _, tc := range []struct {
		name          string
		alg           byte
		width, frames int
	}{
		{"RSA1024-short", piv.AlgRSA1024, 128, 1},
		{"RSA2048-chained", piv.AlgRSA2048, 256, 2},
		{"RSA3072-chained", piv.AlgRSA3072, 384, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &guardStub{}
			var events []guardEvent
			g := openGuardTest(t, stub, "sign", testCase{Slot: 0x83, Alg: tc.alg}, func(_ string, data any) error {
				events = append(events, data.(guardEvent))
				return nil
			})
			client := piv.NewClient(g).WithRSACommandChaining()
			if err := client.VerifyPIN("testPIN"); err != nil {
				t.Fatal(err)
			}
			representative, err := rsascheme.EncodePKCS1v15(tc.width, crypto.SHA256, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			before := stub.calls
			// The stub acknowledges the exchange but returns no signature.
			if _, err := client.Authenticate(tc.alg, 0x83, representative); err == nil || stub.calls != before+tc.frames {
				t.Fatalf("signature frames = %d, error = %v", stub.calls-before, err)
			}
			if len(events) != 3+tc.frames || events[2].Kind != "verify-pin" || events[2].APDU != nil {
				t.Fatalf("unexpected signature trace: %+v", events)
			}
			for _, event := range events[3:] {
				if event.Kind != "sign" || event.APDU == nil || event.APDU.Chained != (tc.frames == 2) ||
					event.APDU.Extended {
					t.Fatalf("unexpected signature APDU: %+v", event)
				}
			}
			if _, err := client.Authenticate(tc.alg, 0x83, representative); !errors.Is(err, iso7816.ErrNotTransmitted) || stub.calls != before+tc.frames {
				t.Fatalf("second signature reached card: %v", err)
			}
		})
	}
}

func TestGuardBlocksExtendedSignature(t *testing.T) {
	stub := &guardStub{}
	g := openGuardTest(t, stub, "sign", testCase{Slot: 0x83, Alg: piv.AlgRSA3072}, nil)
	client := piv.NewClient(g)
	if err := client.VerifyPIN("testPIN"); err != nil {
		t.Fatal(err)
	}
	representative, err := rsascheme.EncodePKCS1v15(384, crypto.SHA256, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	before := stub.calls
	if _, err := client.Authenticate(piv.AlgRSA3072, 0x83, representative); !errors.Is(err, iso7816.ErrNotTransmitted) || stub.calls != before {
		t.Fatalf("extended signature reached the card: %v", err)
	}
}

func TestGuardClearFallbackRequiresDirectAbsence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		readReply []byte
		sw2       byte
		safe      bool
	}{
		{"direct-6A80", []byte{0x6A, 0x80}, 0x80, true},
		{"direct-6A82", []byte{0x6A, 0x82}, 0x82, true},
		{"direct-6A88", []byte{0x6A, 0x88}, 0x88, true},
		{"continued-6A80", []byte{0x61, 0x02}, 0x80, false},
		{"continued-6A82", []byte{0x61, 0x02}, 0x82, false},
		{"continued-6A88", []byte{0x61, 0x02}, 0x88, false},
		{"absence-with-data", []byte{0xFF, 0x6A, 0x80}, 0x80, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &guardStub{reply: func(cmd *iso7816.Command) ([]byte, error) {
				switch cmd.Ins {
				case 0xDB:
					if bytes.HasSuffix(cmd.Data, []byte{0x53, 0}) {
						return []byte{0x6A, tc.sw2}, nil
					}
				case 0xCB:
					return tc.readReply, nil
				case 0xC0:
					return []byte{0x6A, tc.sw2}, nil
				}
				return guardSuccess(cmd)
			}}
			g := openGuardTest(t, stub, "delete", testCase{Slot: 0x9D, Alg: piv.AlgECCP256}, nil)
			client := piv.NewClient(g)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, make([]byte, 16)); err != nil {
				t.Fatal(err)
			}
			err := client.DeleteCertificate(0x9D)
			if sw, direct := piv.CommandResponseStatus(err); !direct || sw != 0x6A00|uint16(tc.sw2) {
				t.Fatalf("clear status not preserved: %v", err)
			}
			_, _ = client.GetData(piv.ObjectCertKeyMgmt)
			before := stub.calls
			err = client.PutData(0xFF900D, []byte{0x7F, 0x48, 0})
			if tc.safe {
				if err != nil || stub.calls != before+1 {
					t.Fatalf("write after direct readback: %v", err)
				}
			} else if !errors.Is(err, iso7816.ErrNotTransmitted) || stub.calls != before {
				t.Fatalf("write after unproven readback: %v", err)
			}
		})
	}
}

func TestGuardStopsBeforeCredentialWhenMarkerFails(t *testing.T) {
	for _, tc := range []struct {
		phase   string
		present func(*piv.Client) error
	}{
		{"import", func(client *piv.Client) error {
			return client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, make([]byte, 16))
		}},
		{"sign", func(client *piv.Client) error { return client.VerifyPIN("testPIN") }},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			stub := &guardStub{}
			g := openGuardTest(t, stub, tc.phase, testCase{Slot: 0x9D, Alg: piv.AlgECCP256}, nil)
			unsafeError := errors.New("marker details must stay private")
			calls := 0
			g.beforeSensitive = func() error {
				calls++
				return unsafeError
			}
			client := piv.NewClient(g)
			before := stub.calls
			err := tc.present(client)
			if !errors.Is(err, errStopMarker) || !errors.Is(err, iso7816.ErrNotTransmitted) || errors.Is(err, unsafeError) {
				t.Fatalf("marker failure through SDK = %v", err)
			}
			if !g.halted() || g.authCount() != 0 || stub.calls != before || calls != 1 {
				t.Fatalf("halted = %t, MGM = %d, transmissions = %d (had %d), marker calls = %d",
					g.halted(), g.authCount(), stub.calls, before, calls)
			}
			if err := client.Select(); !errors.Is(err, errStopMarker) || stub.calls != before || calls != 1 {
				t.Fatalf("stopped connection accepted a later APDU: %v", err)
			}
		})
	}
}

func TestGuardRecordsMarkerOnceBeforeFirstSensitiveAPDU(t *testing.T) {
	calls := 0
	stub := &guardStub{reply: func(cmd *iso7816.Command) ([]byte, error) {
		if (cmd.Ins == 0x87 || cmd.Ins == 0xDB) && calls != 1 {
			t.Fatalf("sensitive APDU reached the transport with %d marker calls", calls)
		}
		return guardSuccess(cmd)
	}}
	g := openGuardTest(t, stub, "delete", testCase{Slot: 0x9D, Alg: piv.AlgECCP256}, nil)
	g.beforeSensitive = func() error {
		calls++
		return nil
	}
	client := piv.NewClient(g)
	if _, err := client.GetData(piv.ObjectCertKeyMgmt); err != nil || calls != 0 {
		t.Fatalf("read APDU called the marker callback %d times: %v", calls, err)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if err := client.PutData(0xFF900D, []byte{0x7F, 0x48, 0}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || g.authCount() != 1 {
		t.Fatalf("marker calls = %d, MGM = %d", calls, g.authCount())
	}
}
