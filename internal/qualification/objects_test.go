package qualification

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/simtest"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestObjectInventoryMatchesCLIShape(t *testing.T) {
	device := simtest.New(t, sim.Spec{Model: "yubikey-5c-nfc-5.7.4", Slots: map[piv.Slot]sim.Slot{0x9a: {Key: piv.AlgECCP256, SyntheticCertificate: true}}})
	_, client := simtest.Connect(t, device)
	result, err := ListObjects(client)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Objects) != 15 {
		t.Fatalf("inventory has %d entries", len(result.Objects))
	}
	seeded := false
	for _, record := range result.Objects {
		if record.Tag == "5FC105" {
			seeded = record.Present && record.Size > 0
		}
	}
	if !seeded {
		t.Fatal("seeded certificate was absent")
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err = json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 1 || decoded["objects"] == nil {
		t.Fatal("unexpected CLI result shape")
	}
}

type failingObjectCard struct{ piv.Card }

func (failingObjectCard) Transmit([]byte) ([]byte, error) { return nil, errors.New("test transport") }
func TestObjectInventoryStopsAtTransportFailure(t *testing.T) {
	_, err := ListObjects(piv.NewClient(failingObjectCard{}))
	if err == nil {
		t.Fatal("transport failure classified as absent object")
	}
}
