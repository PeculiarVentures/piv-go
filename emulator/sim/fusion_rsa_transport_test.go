package sim_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionRSA3072SigningTransport(t *testing.T) {
	dev, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-rsa3072-signing")
	conn, client := selectedCard(t, dev)
	target := fusionRetiredImportTargets()[1] // Slot 83.
	fixture := newFusionRSAFixture(t, piv.AlgRSA3072, 3072)
	importFusionAdapterFixture(t, conn, kit, target, fixture)

	// An unconfigured client sends a single extended GENERAL AUTHENTICATE.
	extended := piv.NewClient(conn)
	signExtended := func() error {
		return checkFusionSignature(extended, fixture.algorithm, target.slot, fixture.public)
	}
	if err := signExtended(); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("extended signing without PIN: %v", err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	invalid := bytes.Repeat([]byte{0xff}, 384)
	if _, err := extended.Authenticate(fixture.algorithm, target.slot, invalid); !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("extended signing with a representative larger than the modulus: %v", err)
	}
	if err := dev.InjectFault(sim.Fault{Class: sim.CommandSign, Point: sim.FaultRejectBefore, Occurrence: 1}); err != nil {
		t.Fatal(err)
	}
	if err := signExtended(); !errors.Is(err, iso7816.ErrNotTransmitted) {
		t.Fatalf("extended signing with a rejection before transmit: %v", err)
	}

	if err := signExtended(); !errors.Is(err, sim.ErrTransport) || errors.Is(err, iso7816.ErrNotTransmitted) {
		t.Fatalf("extended signature = %v, want a lost response", err)
	}
	events := dev.Events()
	event := events[len(events)-1]
	if event.Class != sim.CommandSign || event.Kind != "apdu" || event.Selector != target.slot.String() || event.SW != 0 {
		t.Fatalf("extended signature event = %+v, want no status word", event)
	}
	if err := dev.Problems(); err != nil {
		t.Fatalf("modeled lost response left simulator problems: %v", err)
	}
	if _, err := conn.Transmit([]byte{0, 0x20, 0, 0x80, 0}); !errors.Is(err, sim.ErrUnusable) {
		t.Fatalf("exchange after the lost response: %v", err)
	}

	if err := dev.Reinsert(); err != nil {
		t.Fatal(err)
	}
	conn, client = selectedCard(t, dev)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	var log fusionSignAPDULog
	client = piv.NewClient(piv.WithAPDULogger(conn, &log))
	session := adapters.NewSession(client, adapters.WithReaderName(dev.Info().ReaderName))
	runtime := adapters.NewRuntime(session, safenet.NewAdapter())
	if err := checkFusionSignature(runtime.Session.Client, fixture.algorithm, target.slot, fixture.public); err != nil {
		t.Fatal(err)
	}

	want := []struct {
		direction string
		length    int
		framing   []byte
	}{
		{"->", 5 + 216, []byte{0x10, 0x87, 0x05, 0x83, 216}},
		{"<-", 2, []byte{0x90, 0x00}},
		{"->", 6 + 178, []byte{0x00, 0x87, 0x05, 0x83, 178}},
		{"<-", 258, []byte{0x61, 0x88}},
		{"->", 5, []byte{0x00, 0xc0, 0x00, 0x00, 0x88}},
		{"<-", 138, []byte{0x90, 0x00}},
	}
	if len(log) != 2*len(want) {
		t.Fatalf("logged %d frames for PKCS#1 and PSS, want %d", len(log), 2*len(want))
	}
	for i, event := range log {
		frame := want[i%len(want)]
		matches := bytes.HasPrefix(event.Payload, frame.framing)
		if frame.direction == "<-" {
			matches = bytes.HasSuffix(event.Payload, frame.framing)
		}
		if event.Direction != frame.direction || len(event.Payload) != frame.length || !matches {
			t.Errorf("frame %d direction %s length %d, want %s length %d and framing %X",
				i, event.Direction, len(event.Payload), frame.direction, frame.length, frame.framing)
		}
	}
}

type fusionSignAPDULog []piv.APDUEvent

func (log *fusionSignAPDULog) LogAPDU(event piv.APDUEvent) { *log = append(*log, event) }
