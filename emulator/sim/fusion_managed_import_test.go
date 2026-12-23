package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionManagedImportFaultEvidence(t *testing.T) {
	fixture := newFusionRSAFixture(t, piv.AlgRSA2048, 2048)
	frames := fusionManagedImportFrames(fusionKeyManagementImportTarget, fixture)
	for _, tc := range []struct {
		name     string
		fault    sim.Fault
		stage    string
		outcome  piv.Outcome
		writes   int
		revision uint64
	}{
		{"first component rejected", sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultRejectBefore, Occurrence: 1}, "import RSA prime p", piv.NotSent, 1, 0},
		{"chained modulus interrupted", sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultRejectBefore, Occurrence: 6}, "import RSA public modulus", piv.Unknown, 7, 0},
		{"final component reply lost", sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultDropAfterCommit, Occurrence: 7}, "import RSA public exponent", piv.Unknown, 8, 1},
		{"mirror reply lost", sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultDropAfterCommit, Occurrence: 8}, "store imported public key", piv.Unknown, len(frames), 2},
		{"mirror GET RESPONSE failed", sim.Fault{Class: sim.CommandGetResponse, Point: sim.FaultRejectBefore, Occurrence: 1}, "verify imported public key", piv.Unknown, len(frames), 2},
		{"end failed after verified import", sim.Fault{Point: sim.FaultEndFails, Occurrence: 1}, "end", piv.Applied, len(frames), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := store.NewMemory()
			const id = "fusion-managed-import-fault"
			device, kit := createTestCard(t, repo, "fusion-public@1", id)
			conn, _ := selectedCard(t, device)
			recorder := &fusionImportRecorder{Conn: conn}
			session, trace := fusionManagedImportSession(device, recorder, kit)
			before := device.Info().Revision
			if err := device.InjectFault(tc.fault); err != nil {
				t.Fatal(err)
			}
			err := safenet.NewAdapter().ImportKey(session, fusionImportSlot, fixture.algorithm, fixture.private, 0, 0)
			var op *piv.OperationError
			if !errors.Is(err, sim.ErrTransport) || !errors.As(err, &op) || op.Operation != piv.OperationImportKey ||
				op.Stage != tc.stage || op.Outcome != tc.outcome {
				t.Fatalf("SDK import error = %v, want import-key stage %q outcome %v", err, tc.stage, tc.outcome)
			}
			var mutation *adapters.SlotMutationError
			if tc.outcome == piv.NotSent {
				if errors.As(err, &mutation) || !errors.Is(err, iso7816.ErrNotTransmitted) {
					t.Fatalf("first write rejected before transmission: %v", err)
				}
			} else {
				stage := tc.stage
				if tc.outcome == piv.Applied {
					stage = "transaction cleanup"
				}
				if !errors.As(err, &mutation) || mutation.Stage != stage || mutation.Slot != fusionImportSlot || !mutation.PrivateKeyMayHaveChanged {
					t.Fatalf("slot mutation evidence at stage %q missing: %v", stage, err)
				}
			}
			recorder.checkWrites(t, frames[:tc.writes])
			if fusionRawAPDULogCount(trace) != 0 {
				t.Fatal("faulted import produced raw APDU log entries")
			}
			events := device.Events()
			if len(events) == 0 || events[len(events)-1].Fault != tc.fault.Point {
				t.Fatal("an exchange followed the fault")
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			if got := device.Info().Revision; got != before+tc.revision {
				t.Fatalf("reopened revision = %d, want %d", got, before+tc.revision)
			}
			conn, client := selectedCard(t, device)
			selectFusionAdmin(t, conn)
			if tc.revision == 0 {
				checkFusionImportDeleted(t, conn, client, fusionKeyManagementImportTarget, fixture)
				return
			}
			fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0xaa)
			if tc.revision == 1 {
				fusionImportRead(t, conn, fusionImportMirrorTag, nil, 0)
				fusionImportRead(t, conn, piv.ObjectCertKeyMgmt, nil, 0)
				orphan := &fusionImportRecorder{Conn: conn}
				retry, _ := fusionManagedImportSession(device, orphan, kit)
				err := safenet.NewAdapter().ImportKey(retry, fusionImportSlot, fixture.algorithm, fixture.private, 0, 0)
				var refused *piv.OperationError
				if !errors.Is(err, safenet.ErrImportSlotNotEmpty) || !errors.As(err, &refused) || refused.Outcome != piv.NotSent {
					t.Fatalf("SDK import over private key without public objects: %v", err)
				}
				orphan.checkWrites(t, nil)
			} else {
				fusionImportRead(t, conn, fusionImportMirrorTag, fixture.canonicalMirror, 0x17)
			}
			checkFusionImportedKey(t, client, kit, fusionImportSlot, fixture)
		})
	}
}

type fusionImportReplyOverride struct {
	*fusionImportRecorder
	command, from, to []byte
	remaining         int
	replaced          bool
}

func (c *fusionImportReplyOverride) Transmit(frame []byte) ([]byte, error) {
	response, err := c.fusionImportRecorder.Transmit(frame)
	if err == nil && bytes.Equal(frame, c.command) {
		c.remaining--
		if c.remaining == 0 && c.from == nil {
			c.replaced = true
			return bytes.Clone(c.to), nil
		}
		if c.remaining == 0 && bytes.Contains(response, c.from) {
			c.replaced = true
			return bytes.Replace(response, c.from, c.to, 1), nil
		}
	}
	return response, err
}

func (c *fusionImportReplyOverride) DirectAPDUResponses(transport any) bool { return c == transport }

func TestFusionManagedImportChecksPreflightAndReadback(t *testing.T) {
	fixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	other := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	version := []byte{0x81, 0xcb, 0xdf, 0x30, 0x08}
	metadata := []byte{0x81, 0xcb, 0x3f, 0xff, 5, 0x4d, 3, 0xff, 0x90, 0x0d, 0}
	object := func(tag uint) []byte {
		return append(append([]byte{0, 0xcb, 0x3f, 0xff, 5}, fusionImportSelector(tag)...), 0)
	}
	slot, differentSlot := []byte{0x83, 1, byte(fusionImportSlot)}, []byte{0x83, 1, byte(piv.SlotSignature)}
	public := append(bytes.Clone(fixture.canonicalMirror), 0x90, 0)
	for _, tc := range []struct {
		name              string
		command, from, to []byte
		occurrence        int
		stage             string
		outcome           piv.Outcome
		cause             error
	}{
		{"wrong admin version", version, []byte("v4.00"), []byte("v4.01"), 1, "read-version", piv.NotSent, safenet.ErrImportTargetUnsupported},
		{"wrong empty metadata slot", metadata, slot, differentSlot, 1, "inspect import metadata", piv.NotSent, safenet.ErrImportSlotStateUnknown},
		{"public object present", object(piv.ObjectCertKeyMgmt), []byte{0x6a, 0x80}, public, 1, "inspect standard slot object", piv.NotSent, safenet.ErrImportSlotNotEmpty},
		{"wrong installed origin", metadata, []byte{0x9d, 1, 0xaa}, []byte{0x9d, 1, 0x55}, 2, "verify import metadata", piv.Unknown, nil},
		{"wrong installed slot", metadata, slot, differentSlot, 2, "verify import metadata", piv.Unknown, nil},
		{"wrong installed algorithm", metadata, []byte{0x80, 1, piv.AlgECCP256}, []byte{0x80, 1, piv.AlgECCP384}, 2, "verify import metadata", piv.Unknown, nil},
		{"different public mirror", object(fusionImportMirrorTag), fixture.canonicalMirror, other.canonicalMirror, 2, "verify imported public key", piv.Unknown, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-managed-import-readback")
			conn, _ := selectedCard(t, device)
			recorder := &fusionImportRecorder{Conn: conn}
			transport := &fusionImportReplyOverride{
				fusionImportRecorder: recorder, command: tc.command, from: tc.from, to: tc.to, remaining: tc.occurrence,
			}
			session, trace := fusionManagedImportSession(device, transport, kit)
			before := device.Info().Revision
			err := safenet.NewAdapter().ImportKey(session, fusionImportSlot, fixture.algorithm, fixture.private, 0, 0)
			var op *piv.OperationError
			if !transport.replaced || !errors.As(err, &op) || op.Outcome != tc.outcome || op.Stage != tc.stage ||
				tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("SDK import error = %v, want stage %q outcome %v", err, tc.stage, tc.outcome)
			}
			if fusionRawAPDULogCount(trace) != 0 {
				t.Fatal("import produced raw APDU log entries")
			}
			if tc.outcome == piv.NotSent {
				recorder.checkWrites(t, nil)
				if device.Info().Revision != before {
					t.Fatal("preflight failure changed persistent state")
				}
				if bytes.Equal(tc.command, version) {
					for _, event := range device.Events() {
						if event.Class == sim.CommandGAChallenge || event.Class == sim.CommandGAResponse {
							t.Fatal("wrong admin version reached management authentication")
						}
					}
				}
				return
			}
			recorder.checkWrites(t, fusionManagedImportFrames(fusionKeyManagementImportTarget, fixture))
			var mutation *adapters.SlotMutationError
			if !errors.As(err, &mutation) || mutation.Stage != tc.stage || !mutation.PrivateKeyMayHaveChanged {
				t.Fatalf("post-write slot mutation evidence missing at stage %q: %v", tc.stage, err)
			}
		})
	}
}

// fusionContinuedAbsence reports the same status as the native GET DATA, but
// only after a GET RESPONSE. It simulates an unqualified absence result.
type fusionContinuedAbsence struct {
	*fusionImportRecorder
	tag              uint
	status           uint16
	waiting, handled bool
}

func (c *fusionContinuedAbsence) Transmit(frame []byte) ([]byte, error) {
	if c.waiting && len(frame) >= 2 && frame[1] == 0xc0 {
		c.waiting, c.handled = false, true
		return []byte{byte(c.status >> 8), byte(c.status)}, nil
	}
	response, err := c.fusionImportRecorder.Transmit(frame)
	probe := append(append([]byte{0, 0xcb, 0x3f, 0xff, 5}, fusionImportSelector(c.tag)...), 0)
	if err == nil && bytes.Equal(frame, probe) && bytes.Equal(response, []byte{0x6a, 0x80}) {
		c.waiting = true
		return []byte{0x61, 1}, nil
	}
	return response, err
}

func (c *fusionContinuedAbsence) DirectAPDUResponses(transport any) bool { return c == transport }

func TestFusionManagedImportRequiresDirectAbsenceStatus(t *testing.T) {
	fixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	for _, tc := range []struct {
		name  string
		tag   uint
		stage string
	}{
		{"direct absence", 0, ""},
		{"standard object via continuation", piv.ObjectCertKeyMgmt, "inspect standard slot object"},
		{"mirror object via continuation", fusionImportMirrorTag, "inspect mirror slot object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-managed-import-absence")
			conn, _ := selectedCard(t, device)
			recorder := &fusionImportRecorder{Conn: conn}
			transport := &fusionContinuedAbsence{fusionImportRecorder: recorder, tag: tc.tag, status: iso7816.SwWrongData}
			session, trace := fusionManagedImportSession(device, transport, kit)
			before := device.Info().Revision
			err := safenet.NewAdapter().ImportKey(session, fusionImportSlot, fixture.algorithm, fixture.private, 0, 0)
			if fusionRawAPDULogCount(trace) != 0 {
				t.Fatal("import produced raw APDU log entries")
			}
			if tc.stage == "" {
				if err != nil {
					t.Fatalf("SDK import with direct absence: %v", err)
				}
				recorder.checkWrites(t, fusionManagedImportFrames(fusionKeyManagementImportTarget, fixture))
				return
			}
			var op *piv.OperationError
			if !transport.handled || !errors.Is(err, safenet.ErrImportSlotStateUnknown) || !errors.As(err, &op) ||
				op.Outcome != piv.NotSent || op.Stage != tc.stage {
				t.Fatalf("continued absence = %v, want unverified slot at stage %q", err, tc.stage)
			}
			recorder.checkWrites(t, nil)
			if device.Info().Revision != before {
				t.Fatal("unqualified absence changed persistent state")
			}
		})
	}
}

func TestFusionManagedImportFileNotFoundPreflight(t *testing.T) {
	fixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	for _, target := range []fusionImportTarget{fusionKeyManagementImportTarget, fusionRetiredImportTargets()[1]} {
		standard, err := piv.ObjectIDForSlot(target.slot)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name         string
			tag          uint
			stage        string
			continuation bool
			metadata     bool
		}{
			{name: "direct standard absence", tag: standard},
			{name: "direct mirror absence", tag: target.mirror},
			{name: "continued standard absence", tag: standard, stage: "inspect standard slot object", continuation: true},
			{name: "continued mirror absence", tag: target.mirror, stage: "inspect mirror slot object", continuation: true},
			{name: "missing generation metadata", tag: target.generation, stage: "inspect import metadata", metadata: true},
		} {
			t.Run(target.slot.String()+"/"+tc.name, func(t *testing.T) {
				device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-import-file-not-found")
				conn, _ := selectedCard(t, device)
				recorder := &fusionImportRecorder{Conn: conn}
				var transport piv.Card
				var injected func() bool
				if tc.continuation {
					continued := &fusionContinuedAbsence{fusionImportRecorder: recorder, tag: tc.tag, status: iso7816.SwFileNotFound}
					transport, injected = continued, func() bool { return continued.handled }
				} else {
					command := &iso7816.Command{Ins: 0xCB, P1: 0x3F, P2: 0xFF, Data: fusionImportSelector(tc.tag), Le: 256}
					from := []byte{0x6A, 0x80}
					if tc.metadata {
						command.Cla = 0x81
						command.Data = iso7816.EncodeTLV(0x4D, iso7816.EncodeTag(tc.tag))
						from = nil
					}
					override := &fusionImportReplyOverride{fusionImportRecorder: recorder, command: command.Bytes(), from: from, to: []byte{0x6A, 0x82}, remaining: 1}
					transport, injected = override, func() bool { return override.replaced }
				}
				session, _ := fusionManagedImportSession(device, transport, kit)
				before := device.Info().Revision
				err := safenet.NewAdapter().ImportKey(session, target.slot, fixture.algorithm, fixture.private, 0, 0)
				if !injected() {
					t.Fatal("expected the preflight exchange to return 6A82")
				}
				if tc.stage == "" {
					if err != nil {
						t.Fatalf("direct 6A82 on an empty public object prevented import: %v", err)
					}
					recorder.checkWrites(t, fusionManagedImportFrames(target, fixture))
					return
				}
				var op *piv.OperationError
				if !errors.Is(err, safenet.ErrImportSlotStateUnknown) || !iso7816.IsStatus(err, iso7816.SwFileNotFound) ||
					!errors.As(err, &op) || op.Stage != tc.stage || op.Outcome != piv.NotSent {
					t.Fatalf("unverified absence at %s = %v", tc.stage, err)
				}
				recorder.checkWrites(t, nil)
				if device.Info().Revision != before {
					t.Fatal("unverified absence changed persistent state")
				}
			})
		}
	}
}
