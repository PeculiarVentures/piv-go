package sim_test

import (
	"bytes"
	"crypto/aes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestReplyStatusFaultValidation(t *testing.T) {
	d, _ := createCard(t, store.NewMemory(), "neo-public@1")
	for _, sw := range []uint16{0, 0x6100, 0x6c10, 0x7000, 0x9000, 0x91ff} {
		fault := sim.Fault{Class: sim.CommandVerify, Point: sim.FaultReplyStatus, Occurrence: 1, SW: sw}
		if err := d.InjectFault(fault); !errors.Is(err, sim.ErrInvalidFault) {
			t.Errorf("accepted nonterminal or nonfailure status %04X: %v", sw, err)
		}
	}
	for _, class := range []sim.CommandClass{"", sim.CommandGetResponse, sim.CommandPutData, "unknown-class"} {
		fault := sim.Fault{Class: class, Point: sim.FaultReplyStatus, Occurrence: 1, SW: 0x6a80}
		if err := d.InjectFault(fault); !errors.Is(err, sim.ErrInvalidFault) {
			t.Errorf("accepted status fault for class %q: %v", class, err)
		}
	}
	if err := d.InjectFault(sim.Fault{Class: sim.CommandVerify, Point: sim.FaultRejectBefore, Occurrence: 1, SW: 0x6a80}); !errors.Is(err, sim.ErrInvalidFault) {
		t.Errorf("accepted a status on a transport fault: %v", err)
	}
	if err := d.Problems(); err != nil {
		t.Fatal(err)
	}
}

func TestReplyStatusCredentialRetryAndFaultOrder(t *testing.T) {
	for _, point := range []sim.FaultPoint{sim.FaultRejectBefore, sim.FaultAbortBeforeCommit} {
		t.Run(string(point), func(t *testing.T) {
			repo := store.NewMemory()
			d, _ := createCard(t, repo, "neo-public@1")
			_, client := selectedCard(t, d)
			before := d.Info()
			const status = 0x6581
			for _, f := range []sim.Fault{
				{Class: sim.CommandVerify, Point: point, Occurrence: 1},
				{Class: sim.CommandVerify, Point: sim.FaultReplyStatus, Occurrence: 1, SW: status},
			} {
				if err := d.InjectFault(f); err != nil {
					t.Fatal(err)
				}
			}
			err := client.VerifyPIN("999999")
			wantFault, wantSW := sim.FaultReplyStatus, uint16(status)
			if point == sim.FaultRejectBefore {
				wantFault, wantSW = point, 0
				if !errors.Is(err, sim.ErrTransport) || !errors.Is(err, iso7816.ErrNotTransmitted) {
					t.Fatalf("early fault was not a transport rejection: %v", err)
				}
			} else if !iso7816.IsStatus(err, status) || errors.Is(err, iso7816.ErrNotTransmitted) {
				t.Fatalf("fault was not a direct status %04X: %v", status, err)
			}
			events := d.Events()
			got := events[len(events)-1]
			if got.Fault != wantFault || got.SW != wantSW || got.Kind != "apdu" || got.Reason != "" ||
				got.RevisionBefore != before.Revision || got.RevisionAfter != before.Revision || len(got.CounterChanges) != 0 {
				t.Fatalf("unexpected VERIFY event: %+v", got)
			}
			if info := d.Info(); info.Revision != before.Revision || info.Counters["pin"] != before.Counters["pin"] {
				t.Fatalf("fault changed the in-memory revision or retry counter: %+v", info)
			}
			if problems := d.Problems(); !errors.Is(problems, sim.ErrUnusedFaults) || errors.Is(problems, sim.ErrUnmodeled) {
				t.Fatalf("the losing fault should remain unused: %v", problems)
			}
			if point == sim.FaultRejectBefore {
				if err := client.VerifyPIN("999999"); !iso7816.IsStatus(err, status) {
					t.Fatalf("early transport failure used up the status fault: %v", err)
				}
				if err := d.Problems(); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := reopenTestCard(t, repo, "card")
			if info := reopened.Info(); info.Revision != before.Revision || info.Counters["pin"] != before.Counters["pin"] {
				t.Fatalf("fault persisted a revision or retry counter: %+v", info)
			}
			_, client = selectedCard(t, reopened)
			if err := client.VerifyPIN("999999"); !iso7816.IsStatus(err, 0x63c2) {
				t.Fatalf("retry did not spend exactly one attempt: %v", err)
			}
		})
	}
}

func TestReplyStatusDiscardsManagementAuthenticationChanges(t *testing.T) {
	d, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "card")
	conn, _ := selectedCard(t, d)
	const status = 0x6985
	plan := func(class sim.CommandClass) {
		t.Helper()
		if err := d.InjectFault(sim.Fault{Class: class, Point: sim.FaultReplyStatus, Occurrence: 1, SW: status}); err != nil {
			t.Fatal(err)
		}
	}
	challenge := iso7816.Command{Ins: 0x87, P1: piv.AlgAES128, P2: byte(piv.SlotManagement), Data: []byte{0x7c, 2, 0x81, 0}, Le: 256}
	answer := challenge
	answer.Data = iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, make([]byte, aes.BlockSize)))
	plan(sim.CommandGAChallenge)
	fusionImportExchange(t, conn, challenge.Bytes(), status, 0)
	// Without a published challenge, the response must stop before proof verification.
	fusionImportExchange(t, conn, answer.Bytes(), iso7816.SwConditionsNotMet, 0)
	block, err := aes.NewCipher(kit.MGM())
	if err != nil {
		t.Fatal(err)
	}
	proof := make([]byte, aes.BlockSize)
	block.Encrypt(proof, fusionImportChallenge(t, conn))
	answer.Data = iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, proof))
	plan(sim.CommandGAResponse)
	fusionImportExchange(t, conn, answer.Bytes(), status, 0)
	generate := iso7816.Command{Ins: 0x47, P2: byte(piv.SlotAuthentication), Data: []byte{0xac, 3, 0x80, 1, piv.AlgRSA1024}, Le: 256}
	fusionImportExchange(t, conn, generate.Bytes(), iso7816.SwSecurityNotSatisfied, 0)
	// The failed answer neither authorized the session nor consumed the old challenge.
	fusionImportExchange(t, conn, answer.Bytes(), iso7816.SwSuccess, 0)
	fusionImportExchange(t, conn, generate.Bytes(), iso7816.SwWrongData, 0)
}

func TestReplyStatusDiscardsResponseContinuation(t *testing.T) {
	d, kit := createCardFromSpec(t, store.NewMemory(), "card", populatedFusionImage(t))
	conn, _ := selectedCard(t, d)
	fusionImportAuthenticate(t, conn, kit.MGM())
	value := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0xa5}, 300))
	fusionImportPut(t, conn, piv.ObjectCHUID, value, iso7816.SwSuccess)
	read := baselineReadCommand(piv.ObjectCHUID, 256)
	reply, err := conn.Transmit(read)
	if err != nil || len(reply) != 258 || reply[256] != 0x61 {
		t.Fatalf("GET DATA failed to establish an old continuation: %X, %v", reply, err)
	}
	const status = 0x6a82
	if err := d.InjectFault(sim.Fault{Class: sim.CommandGetData, Point: sim.FaultReplyStatus, Occurrence: 1, SW: status}); err != nil {
		t.Fatal(err)
	}
	fusionImportExchange(t, conn, read, status, 0)
	if reply, err := conn.Transmit([]byte{0, 0xc0, 0, 0, 0}); reply != nil || !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatalf("unsolicited GET RESPONSE after a status fault: %X, %v", reply, err)
	}
	if problems := d.Problems(); !errors.Is(problems, sim.ErrUnmodeled) || errors.Is(problems, sim.ErrUnusedFaults) {
		t.Fatalf("unexpected diagnostics: %v", problems)
	}
}

func TestReplyStatusOnFinalChainedWrite(t *testing.T) {
	d, kit := createTestCardFromSpec(t, store.NewMemory(), "card", populatedFusionImage(t))
	conn, client := selectedCard(t, d)
	fusionImportAuthenticate(t, conn, kit.MGM())
	old, err := client.GetData(piv.ObjectCHUID)
	if err != nil {
		t.Fatal(err)
	}
	const status = 0x6a84
	if err := d.InjectFault(sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultReplyStatus, Occurrence: 1, SW: status}); err != nil {
		t.Fatal(err)
	}
	value := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0xa5}, 250))
	frames := fusionImportPutFrames(piv.ObjectCHUID, value, true)
	fusionImportExchange(t, conn, frames[0], iso7816.SwSuccess, 0)
	if err := d.Problems(); !errors.Is(err, sim.ErrUnusedFaults) {
		t.Fatalf("chain acknowledgment consumed final-frame fault: %v", err)
	}
	fusionImportExchange(t, conn, frames[1], status, 0)
	if got, err := client.GetData(piv.ObjectCHUID); err != nil || !bytes.Equal(got, old) {
		t.Fatalf("status fault changed the object: %v", err)
	}
	fusionImportPut(t, conn, piv.ObjectCHUID, value, iso7816.SwSuccess)
	if got, err := client.GetData(piv.ObjectCHUID); err != nil || !bytes.Equal(got, value) {
		t.Fatalf("retry of chained write failed: %v", err)
	}
}

func TestReplyStatusCannotHideUnmodeledCommand(t *testing.T) {
	d, _ := createCard(t, store.NewMemory(), "neo-public@1")
	conn, _ := selectedCard(t, d)
	if err := d.InjectFault(sim.Fault{Class: sim.CommandVerify, Point: sim.FaultReplyStatus, Occurrence: 1, SW: 0x6a80}); err != nil {
		t.Fatal(err)
	}
	reply, err := conn.Transmit([]byte{0, 0x20, 0xff, 0x80})
	if reply != nil || !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatalf("unmodeled VERIFY returned %X, %v", reply, err)
	}
	if problems := d.Problems(); !errors.Is(problems, sim.ErrUnmodeled) || !errors.Is(problems, sim.ErrUnusedFaults) {
		t.Fatalf("want a model gap and an unused fault, got %v", problems)
	}
	events := d.Events()
	got := events[len(events)-1]
	if got.Class != sim.CommandVerify || got.Fault != "" || got.Reason != sim.ReasonUnmodeled {
		t.Fatalf("unmodeled event was misclassified: %+v", got)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	_, client := selectedCard(t, d)
	if err := client.VerifyPIN("999999"); !iso7816.IsStatus(err, 0x6a80) {
		t.Fatalf("the unmodeled command used up the status fault: %v", err)
	}
	if problems := d.Problems(); !errors.Is(problems, sim.ErrUnmodeled) || errors.Is(problems, sim.ErrUnusedFaults) {
		t.Fatalf("want a model gap and a used fault, got %v", problems)
	}
}
