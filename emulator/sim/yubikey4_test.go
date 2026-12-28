package sim_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	wrongTestPIN = "864297"
	nextTestPIN  = "497632"
	wrongTestPUK = "86429731"
	nextTestPUK  = "49763215"
)

var (
	yubiKeyVersionAPDU   = []byte{0x00, 0xfd, 0x00, 0x00}
	yubiKeyChangePINAPDU = []byte{0x00, 0x24, 0x00, 0x80}
)

func TestYubiKey4CredentialRefusal(t *testing.T) {
	for _, tc := range []struct {
		operation string
		header    []byte
		counter   string
		kind      piv.CredentialKind
		step      piv.CredentialStep
		change    func(*adapters.Runtime, string, string) error
		next      string
	}{
		{piv.OperationChangePIN, yubiKeyChangePINAPDU, "pin", piv.CredentialPIN, piv.CredentialStepChange, admin.ChangePIN, nextTestPIN},
		{piv.OperationChangePUK, []byte{0, 0x24, 0, 0x81}, "puk", piv.CredentialPUK, piv.CredentialStepChange, admin.ChangePUK, nextTestPUK},
		{piv.OperationUnblockPIN, []byte{0, 0x2c, 0, 0x80}, "puk", piv.CredentialPUK, piv.CredentialStepResetRetryCounter, admin.UnblockPIN, nextTestPIN},
	} {
		for _, backend := range []string{"memory", "filesystem"} {
			t.Run(tc.operation+"/"+backend, func(t *testing.T) {
				repo := consumerRepository(t, backend)
				device, kit := createTestCard(t, repo, yubiKey4Model, "refusal")
				_, rt, conn := selectTestCard(t, device)
				trace := recordYubiKeyAPDUs(rt, conn)
				before := device.Info()
				if got := before.Counters[tc.counter]; got != (sim.Counter{Kind: sim.CounterKnown, Limit: 3, Left: 3}) {
					t.Fatalf("initial %s counter = %+v, want three retries", tc.counter, got)
				}
				wrong, original := wrongTestPIN, kit.PIN()
				if tc.kind == piv.CredentialPUK {
					wrong, original = wrongTestPUK, kit.PUK()
				}
				err := tc.change(rt, wrong, tc.next)
				requireYubiKeyOperation(t, err, tc.operation, piv.Refused)
				requireYubiKeyRejection(t, err, tc.kind, tc.step, 0x63c2, 2, false)
				trace.check(t, tc.header, yubiKeyVersionAPDU)

				wantCounters := before.Counters
				wantCounters[tc.counter] = sim.Counter{Kind: sim.CounterKnown, Limit: 3, Left: 2}
				if after := device.Info(); after.Revision != before.Revision+1 || !maps.Equal(after.Counters, wantCounters) {
					t.Fatalf("refusal state = revision %d, counters %v, want revision %d, counters %v", after.Revision, after.Counters, before.Revision+1, wantCounters)
				}
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}

				reopened := reopenTestCard(t, repo, "refusal")
				client, rt, conn := selectTestCard(t, reopened)
				if info := reopened.Info(); info.Model != yubiKey4Model || !maps.Equal(info.Counters, wantCounters) {
					t.Fatalf("reopened model and counters = %s, %v", info.Model, info.Counters)
				}
				if tc.operation == piv.OperationUnblockPIN {
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatalf("original PIN after refused unblock: %v", err)
					}
				}
				if tc.kind == piv.CredentialPIN && testPINRemaining(t, rt) != 2 {
					t.Fatal("reopened card did not report two PIN retries through PIV")
				}

				trace = recordYubiKeyAPDUs(rt, conn)
				if err := tc.change(rt, original, tc.next); err != nil {
					t.Fatalf("operation with original credential after reopening: %v", err)
				}
				trace.check(t, tc.header)
				if got := reopened.Info().Counters[tc.counter]; got.Left != 3 || got.Blocked {
					t.Fatalf("successful mutation left counter %+v", got)
				}
				if tc.operation == piv.OperationChangePUK {
					if err := admin.UnblockPIN(rt, tc.next, kit.PIN()); err != nil {
						t.Fatalf("new PUK after successful change: %v", err)
					}
				} else if err := rt.Session.Client.VerifyPIN(tc.next); err != nil {
					t.Fatalf("new PIN after successful mutation: %v", err)
				}
			})
		}
	}
}

func TestYubiKeyCredentialRefusalWithoutProof(t *testing.T) {
	for _, tc := range []struct {
		name        string
		model       string
		opaque      bool
		dropVersion bool
		faultClass  sim.CommandClass
		probe       bool
		lastSW      uint16
		outcome     piv.Outcome
	}{
		{name: "NEO", model: neoModel, probe: true, lastSW: 0x9000, outcome: piv.Unknown},
		{name: "opaque transport", model: yubiKey4Model, opaque: true, lastSW: 0x63c2, outcome: piv.Unknown},
		{name: "version reply lost", model: yubiKey4Model, dropVersion: true, probe: true, lastSW: 0x9000, outcome: piv.Unknown},
		{name: "version rejected before transmit", model: yubiKey4Model, faultClass: sim.CommandVendor, probe: true, outcome: piv.Unknown},
		{name: "write rejected before transmit", model: yubiKey4Model, faultClass: sim.CommandChangeRef, outcome: piv.NotSent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), tc.model, "missing-proof")
			client, rt, conn := selectTestCard(t, device)
			var card piv.Card = conn
			if tc.opaque {
				card = struct{ piv.Card }{conn}
			}
			if tc.dropVersion {
				card = &dropYubiKeyVersionReply{Conn: conn}
			}
			if tc.faultClass != "" {
				if err := device.InjectFault(sim.Fault{Class: tc.faultClass, Point: sim.FaultRejectBefore, Occurrence: 1}); err != nil {
					t.Fatal(err)
				}
			}
			trace := recordYubiKeyAPDUs(rt, card)
			before := device.Info()
			start := len(device.Events())
			err := admin.ChangePIN(rt, wrongTestPIN, nextTestPIN)
			requireYubiKeyOperation(t, err, piv.OperationChangePIN, tc.outcome)
			wantRetries, wantRevision := 2, before.Revision+1
			if tc.outcome == piv.NotSent {
				var rejected *piv.CredentialRejectedError
				if !errors.Is(err, iso7816.ErrNotTransmitted) || !errors.Is(err, sim.ErrTransport) || errors.As(err, &rejected) {
					t.Fatalf("rejected before transmit: %v", err)
				}
				wantRetries, wantRevision = 3, before.Revision
			} else {
				requireYubiKeyRejection(t, err, piv.CredentialPIN, piv.CredentialStepChange, 0x63c2, 2, false)
			}
			if tc.probe {
				trace.check(t, yubiKeyChangePINAPDU, yubiKeyVersionAPDU)
			} else {
				trace.check(t, yubiKeyChangePINAPDU)
			}
			events := device.Events()[start:]
			if len(events) == 0 || events[len(events)-1].SW != tc.lastSW || (tc.faultClass != "" && events[len(events)-1].Fault != sim.FaultRejectBefore) {
				t.Fatalf("terminal exchange events = %+v", events)
			}
			if after := device.Info(); after.Revision != wantRevision || after.Counters["pin"].Left != wantRetries {
				t.Fatalf("revision = %d, PIN retries = %d, want %d and %d", after.Revision, after.Counters["pin"].Left, wantRevision, wantRetries)
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatalf("original PIN after uncertain or unsent write: %v", err)
			}
		})
	}
}

func TestQualifiedYubiKeyCredentialRejectionsUntilBlocked(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model} {
		t.Run(model, func(t *testing.T) { checkQualifiedYubiKeyExhaustion(t, model) })
	}
}

func checkQualifiedYubiKeyExhaustion(t *testing.T, model string) {
	t.Helper()
	for _, presentation := range []struct {
		name    string
		header  []byte
		counter string
		kind    piv.CredentialKind
		step    piv.CredentialStep
		present func(*adapters.Runtime, string, string) error
	}{
		{"verify-pin", []byte{0, 0x20, 0, 0x80}, "pin", piv.CredentialPIN, piv.CredentialStepVerify, nil},
		{piv.OperationChangePIN, yubiKeyChangePINAPDU, "pin", piv.CredentialPIN, piv.CredentialStepChange, admin.ChangePIN},
		{piv.OperationChangePUK, []byte{0, 0x24, 0, 0x81}, "puk", piv.CredentialPUK, piv.CredentialStepChange, admin.ChangePUK},
		{piv.OperationUnblockPIN, []byte{0, 0x2c, 0, 0x80}, "puk", piv.CredentialPUK, piv.CredentialStepResetRetryCounter, admin.UnblockPIN},
	} {
		t.Run(presentation.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), model, "blocked")
			_, rt, conn := selectTestCard(t, device)
			trace := recordYubiKeyAPDUs(rt, conn)
			wrong, original, next := wrongTestPIN, kit.PIN(), nextTestPIN
			present := rt.Session.Client.VerifyPIN
			if presentation.kind == piv.CredentialPUK {
				wrong, original = wrongTestPUK, kit.PUK()
			}
			if presentation.name == piv.OperationChangePUK {
				next = nextTestPUK
			}
			if presentation.present != nil {
				present = func(current string) error { return presentation.present(rt, current, next) }
			}
			for _, attempt := range []struct {
				current  string
				sw       uint16
				reported int
				left     int
			}{
				{wrong, 0x63c2, 2, 2},
				{wrong, 0x63c1, 1, 1},
				{wrong, 0x6983, -1, 0},
				{original, 0x6983, -1, 0},
			} {
				before := device.Info()
				err := present(attempt.current)
				wantAPDUs := [][]byte{presentation.header}
				if presentation.present != nil {
					outcome := piv.Unknown
					if attempt.sw == 0x63c2 {
						wantAPDUs = append(wantAPDUs, yubiKeyVersionAPDU)
						if model == yubiKey4Model {
							outcome = piv.Refused
						}
					}
					requireYubiKeyOperation(t, err, presentation.name, outcome)
				}
				requireYubiKeyRejection(t, err, presentation.kind, presentation.step, attempt.sw, attempt.reported, attempt.left == 0)
				trace.check(t, wantAPDUs...)
				wantRevision := before.Revision
				previous := before.Counters[presentation.counter]
				if !previous.Blocked {
					wantRevision++
				}
				previous.Left, previous.Blocked = attempt.left, attempt.left == 0
				before.Counters[presentation.counter] = previous
				if after := device.Info(); !maps.Equal(after.Counters, before.Counters) || after.Revision != wantRevision {
					t.Fatalf("counters = %v and revision = %d after %04X, want %v and %d", after.Counters, after.Revision, attempt.sw, before.Counters, wantRevision)
				}
			}
		})
	}
}

func TestYubiKey4PassivePUKStatus(t *testing.T) {
	device, _ := createTestCard(t, store.NewMemory(), yubiKey4Model, "passive-puk")
	_, rt, conn := selectTestCard(t, device)
	trace := recordYubiKeyAPDUs(rt, conn)
	before := device.Info()
	start := len(device.Events())
	status, err := admin.ReadPINStatus(rt, piv.PINTypePUK)
	if err != nil || status.Type != piv.PINTypePUK || status.RetriesLeft != -1 || status.MaxRetries != -1 ||
		status.Verified || status.Blocked || status.DefaultState != piv.DefaultUnknown || status.DefaultReason != piv.DefaultReasonUnsupported {
		t.Fatalf("passive PUK status = %+v, %v", status, err)
	}
	trace.check(t, []byte{0, 0xf7, 0, 0x81}, []byte{0, 0x20, 0, 0x81})
	events := device.Events()[start:]
	if len(events) != 2 || events[0].SW != 0x6d00 || events[1].SW != 0x6a80 {
		t.Fatalf("PUK read = %+v, want direct 6D00 and 6A80", events)
	}
	if after := device.Info(); after.Revision != before.Revision || !maps.Equal(after.Counters, before.Counters) {
		t.Fatalf("passive PUK read changed revision or counters: %d, %v", after.Revision, after.Counters)
	}
}

func TestYubiKeyDeviceInfoRoundTrip(t *testing.T) {
	for _, model := range []string{yubiKey4Model, neoModel} {
		t.Run(model, func(t *testing.T) {
			spec := sim.Spec{Model: model, Slots: map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256}}}
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "device-info", spec)
			client, rt, conn := selectTestCard(t, device)
			yubiKey, ok := rt.Adapter.(*yubikey.Adapter)
			if !ok {
				t.Fatalf("resolved adapter = %T", rt.Adapter)
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			assertPINSession(t, client, false, 3)
			sign := privateOperationAPDU(piv.AlgECCP256, piv.SlotAuthentication, true, 0x81, make([]byte, 32))
			assertAPDUStatus(t, conn, sign, iso7816.SwSuccess)
			before := device.Info()
			trace := recordYubiKeyAPDUs(rt, conn)
			info, err := yubiKey.ReadDeviceInfo(t.Context(), rt.Session)
			wantVersion := "4.2.8"
			if model == yubiKey4Model {
				if err != nil || info.PIVVersion != wantVersion || info.FirmwareVersion != "4.2.8" ||
					info.FirmwareSource != yubikey.DeviceFirmwareSelect || info.FirmwareError != nil ||
					!info.HasSerial || info.Serial == 0 || info.Serial != before.Serial ||
					!info.HasUSBSupported || info.USBSupported != 0x3f || !info.HasUSBEnabled || info.USBEnabled != 0x3f ||
					info.HasFormFactor || info.FIPSCapable != nil || info.FIPSApproved != nil || info.Model() != "" || info.ModelError == nil {
					t.Fatalf("device info = %+v, %v", info, err)
				}
				trace.check(t, yubiKeyVersionAPDU,
					[]byte{0, 0xa4, 4, 0, 8, 0xa0, 0, 0, 0x05, 0x27, 0x47, 0x11, 0x17, 0},
					[]byte{0, 0x1d, 0, 0},
					[]byte{0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 0x03, 0x08, 0, 0, 0x10, 0, 0x01, 0, 0},
				)
				assertPINSession(t, client, false, 3)
				assertAPDUStatus(t, conn, sign, iso7816.SwSecurityNotSatisfied)
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatalf("fresh PIN verification after restoration: %v", err)
				}
			} else {
				wantVersion = "1.0.4"
				if !errors.Is(err, yubikey.ErrDeviceInfoUnavailable) || errors.Is(err, yubikey.ErrPIVRestore) {
					t.Fatalf("NEO device info should stop before selecting Management: %v", err)
				}
				trace.check(t, yubiKeyVersionAPDU)
				assertPINSession(t, client, false, 3)
				assertAPDUStatus(t, conn, sign, iso7816.SwSuccess)
			}
			if after := device.Info(); after.Revision != before.Revision || !maps.Equal(after.Counters, before.Counters) {
				t.Fatalf("device info changed revision or counters: %d, %v", after.Revision, after.Counters)
			}
			if version, err := yubiKey.PIVVersion(rt.Session); err != nil || version != wantVersion {
				t.Fatalf("PIV version after device info = %q, %v", version, err)
			}
			identity, err := adapters.ReadTokenIdentity(rt)
			if err != nil || identity.SerialError != nil || identity.LabelError != nil ||
				len(identity.SerialNumber) != 4 || binary.BigEndian.Uint32(identity.SerialNumber) != before.Serial ||
				identity.Label != fmt.Sprintf("YubiKey PIV #%d", before.Serial) {
				t.Fatalf("identity after device info = %+v, %v", identity, err)
			}
		})
	}
}

func requireYubiKeyOperation(t *testing.T, err error, id string, outcome piv.Outcome) {
	t.Helper()
	var op *piv.OperationError
	if !errors.As(err, &op) || op.Operation != id || op.Stage != "write" || op.Outcome != outcome {
		t.Fatalf("operation result = %#v (%v), want %s at write with outcome %v", op, err, id, outcome)
	}
}

func requireYubiKeyRejection(t *testing.T, err error, kind piv.CredentialKind, step piv.CredentialStep, sw uint16, retries int, blocked bool) {
	t.Helper()
	var rejection *piv.CredentialRejectedError
	if !errors.As(err, &rejection) || rejection.Kind != kind || rejection.Step != step ||
		rejection.RetriesLeft != retries || rejection.Blocked != blocked || !iso7816.IsStatus(err, sw) {
		t.Fatalf("credential rejection = %#v (%v), want kind %v, step %v, SW %04X, retries %d, blocked %t", rejection, err, kind, step, sw, retries, blocked)
	}
}

type yubiKeyAPDUTrace [][]byte

func (trace *yubiKeyAPDUTrace) LogAPDU(event piv.APDUEvent) {
	if event.Direction != "->" {
		return
	}
	command := event.Payload
	// Only retain complete APDUs for these public applet operations.
	if len(command) > 4 && command[1] != 0xa4 && command[1] != 0xfd && command[1] != 0x1d {
		command = command[:4]
	}
	*trace = append(*trace, slices.Clone(command))
}

func (trace *yubiKeyAPDUTrace) check(t *testing.T, want ...[]byte) {
	t.Helper()
	if !slices.EqualFunc(*trace, want, bytes.Equal) {
		t.Fatalf("APDUs = %X, want %X", *trace, want)
	}
	*trace = nil
}

func recordYubiKeyAPDUs(rt *adapters.Runtime, card piv.Card) *yubiKeyAPDUTrace {
	trace := new(yubiKeyAPDUTrace)
	rt.Session.Client = piv.NewClient(piv.WithAPDULogger(card, trace))
	return trace
}

type dropYubiKeyVersionReply struct{ *sim.Conn }

func (card *dropYubiKeyVersionReply) Transmit(command []byte) ([]byte, error) {
	reply, err := card.Conn.Transmit(command)
	if err == nil && bytes.Equal(command, yubiKeyVersionAPDU) {
		return nil, sim.ErrTransport
	}
	return reply, err
}

func (card *dropYubiKeyVersionReply) DirectAPDUResponses(transport any) bool {
	return card == transport
}
