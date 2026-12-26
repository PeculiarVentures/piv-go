package app

import (
	"reflect"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeySerialPreservesBinaryZeroBytes(t *testing.T) {
	if serial := formatSerial(yubikey.NewAdapter(), []byte{0x00, 0x12, 0x34, 0x00}); serial != "1192960" {
		t.Fatalf("YubiKey serial = %q, want 1192960", serial)
	}
}

func TestNEOOfflineModelMatchesLegacyInspection(t *testing.T) {
	der := mustTestCertificate(t)
	legacy := newNEOHarness(t)
	legacy.version = []byte{1, 0, 4}
	legacy.objects[piv.ObjectCertDigitalSig] = iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, der))

	spec := sim.Spec{
		Model:   "yubikey-neo-3.4.9",
		Slots:   map[piv.Slot]sim.Slot{piv.SlotSignature: {Certificate: der}},
		Retries: sim.Retries{PIN: &sim.Retry{Max: 3, Left: 2}},
	}
	device, err := sim.Create(t.Context(), store.NewMemory(), "neo-inspection", spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Error(err)
		}
	})
	conn, err := device.Connect()
	if err != nil {
		t.Fatal(err)
	}
	open := func(card piv.Card) *adapters.Runtime {
		t.Helper()
		client := piv.NewClient(card)
		if err := client.Select(); err != nil {
			t.Fatal(err)
		}
		return adapters.NewRuntime(adapters.NewSession(client, adapters.WithReaderName("YubiKey NEO Test")), yubikey.NewAdapter())
	}
	want, got := open(legacy.card), open(conn)
	for _, slot := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth} {
		expected, err := slots.DescribeSlot(want, slot)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := slots.DescribeSlot(got, slot)
		if err != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("slot %s: got %+v (%v), want %+v", slot, actual, err, expected)
		}
	}
	expected, err := admin.ReadPINStatus(want, piv.PINTypeCard)
	if err != nil || expected.RetriesLeft != 2 {
		t.Fatalf("legacy PIN status = %+v, %v", expected, err)
	}
	actual, err := admin.ReadPINStatus(got, piv.PINTypeCard)
	if err != nil || actual != expected {
		t.Fatalf("PIN status = %+v (%v), want %+v", actual, err, expected)
	}
	if err := device.Problems(); err != nil {
		t.Fatal(err)
	}
}
