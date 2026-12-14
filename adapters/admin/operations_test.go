package admin_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/piv"
)

type legacyStatusAdapter struct{ adapters.Adapter }

func (legacyStatusAdapter) PINStatus(*adapters.Session, piv.PINType) (adapters.PINStatus, error) {
	return adapters.PINStatus{}, nil
}

func (legacyStatusAdapter) ManagementKeyStatus(*adapters.Session) (adapters.ManagementKeyStatus, error) {
	return adapters.ManagementKeyStatus{}, nil
}

func TestStatusCompatibility(t *testing.T) {
	card := emulator.NewCard()
	card.SetResponse(0x20, nil, 0x63C3)
	session := adapters.NewSession(piv.NewClient(card))
	want := piv.PINStatus{Type: piv.PINTypeCard, RetriesLeft: 3, MaxRetries: -1}
	got, err := admin.ReadPINStatus(adapters.NewRuntime(session, nil), piv.PINTypeCard)
	if err != nil || got != want {
		t.Fatalf("standard PINStatus = %+v, %v; want %+v", got, err, want)
	}
	if reflect.TypeOf(got) != reflect.TypeOf(want) {
		t.Fatal("adapters.PINStatus must remain an alias of piv.PINStatus")
	}
	if len(card.TransmittedCommands) != 1 || !bytes.Equal(card.TransmittedCommands[0], []byte{0, 0x20, 0, byte(piv.PINTypeCard)}) {
		t.Fatalf("standard status must issue only empty VERIFY: %X", card.TransmittedCommands)
	}

	runtime := adapters.NewRuntime(session, legacyStatusAdapter{})
	legacyPIN, err := admin.ReadPINStatus(runtime, piv.PINTypeCard)
	if err != nil || legacyPIN != (piv.PINStatus{}) {
		t.Fatalf("legacy PIN status = %+v, %v", legacyPIN, err)
	}
	legacyManagement, err := admin.ReadManagementKeyStatus(runtime)
	if err != nil || legacyManagement != (adapters.ManagementKeyStatus{}) {
		t.Fatalf("legacy management key status = %+v, %v", legacyManagement, err)
	}
	if len(card.TransmittedCommands) != 1 {
		t.Fatalf("legacy status should be returned without extra probes: %X", card.TransmittedCommands)
	}
}

func TestNativeObservationJSON(t *testing.T) {
	fixtures := []struct {
		value any
		want  string
	}{
		{piv.PINStatus{DefaultState: piv.DefaultChanged}, `"DefaultState":2,"DefaultReason":0`},
		{adapters.ManagementKeyStatus{DefaultReason: piv.DefaultReasonMalformed, Algorithm: piv.AlgAES192}, `"DefaultState":0,"DefaultReason":3,"Algorithm":10`},
		{adapters.SlotDescription{KeyMetadataObservation: adapters.KeyMetadataPresent}, `"KeyMetadataObservation":1`},
	}
	for _, fixture := range fixtures {
		encoded, err := json.Marshal(fixture.value)
		if err != nil || !bytes.Contains(encoded, []byte(fixture.want)) {
			t.Fatalf("%T JSON = %s, %v; missing %s", fixture.value, encoded, err, fixture.want)
		}
	}
}
