package sim

import (
	"crypto/aes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestStatusFaultDoesNotHideInternalModelFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command iso7816.Command
		class   CommandClass
		reason  EventReason
	}{
		{
			name: "handler error",
			command: iso7816.Command{Ins: 0x87, P1: piv.AlgAES128, P2: byte(piv.SlotManagement), Le: 256,
				Data: iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, make([]byte, aes.BlockSize)))},
			class: CommandGAResponse, reason: ReasonDispatch,
		},
		{
			name:    "candidate validation error",
			command: iso7816.Command{Ins: 0x20, P2: byte(piv.PINTypeCard), Data: []byte("99999999"), Le: -1},
			class:   CommandVerify, reason: ReasonStateValidation,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image, err := catalog.Builtin().Image("fusion-public@1")
			if err != nil {
				t.Fatal(err)
			}
			kit, err := FactoryCredentials(image)
			if err != nil {
				t.Fatal(err)
			}
			d, err := Create(t.Context(), store.NewMemory(), "internal-errors", image, kit)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := d.Close(); err != nil {
					t.Error(err)
				}
			})
			conn, err := d.Connect()
			if err != nil {
				t.Fatal(err)
			}
			if err := piv.NewClient(conn).Select(); err != nil {
				t.Fatal(err)
			}
			// Inject invalid model state after opening. Normal snapshot loading rejects it.
			d.snapshot.Current.MGM.Value = []byte{1, 2, 3}
			conn.challenge = make([]byte, aes.BlockSize)
			before := d.Info()
			if err := d.InjectFault(Fault{Class: tc.class, Point: FaultReplyStatus, Occurrence: 1, SW: 0x6a80}); err != nil {
				t.Fatal(err)
			}
			if reply, err := conn.Transmit(tc.command.Bytes()); reply != nil || err != ErrUnmodeled {
				t.Fatalf("expected sanitized ErrUnmodeled, got %X, %v", reply, err)
			}
			events := d.Events()
			event := events[len(events)-1]
			if event.Kind != "unmodeled" || event.Reason != tc.reason || event.Fault != "" || event.SW != 0 ||
				event.RevisionAfter != before.Revision || len(event.CounterChanges) != 0 {
				t.Fatalf("unexpected internal-error event: %+v", event)
			}
			if info := d.Info(); info.Revision != before.Revision || info.Counters["pin"] != before.Counters["pin"] {
				t.Fatalf("internal failure changed the card: %+v", info)
			}
			if problems := d.Problems(); !errors.Is(problems, ErrUnmodeled) || !errors.Is(problems, ErrUnusedFaults) {
				t.Fatalf("want a model failure and an unused status fault, got %v", problems)
			}
		})
	}
}
