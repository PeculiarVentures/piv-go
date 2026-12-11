package admin_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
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

func TestStandardMutationFallbackPreservesOutcomeAndStatus(t *testing.T) {
	for _, tc := range []struct {
		id     string
		header []byte
		run    func(*adapters.Runtime) error
	}{
		{piv.OperationChangePIN, []byte{0, 0x24, 0, 0x80}, func(runtime *adapters.Runtime) error { return admin.ChangePIN(runtime, "123456", "654321") }},
		{piv.OperationChangePUK, []byte{0, 0x24, 0, 0x81}, func(runtime *adapters.Runtime) error { return admin.ChangePUK(runtime, "12345678", "87654321") }},
		{piv.OperationUnblockPIN, []byte{0, 0x2C, 0, 0x80}, func(runtime *adapters.Runtime) error { return admin.UnblockPIN(runtime, "12345678", "654321") }},
		{piv.OperationReset, []byte{0, 0xFB, 0, 0}, func(runtime *adapters.Runtime) error { return admin.ResetToken(runtime, adapters.ResetTokenParams{}) }},
	} {
		t.Run(tc.id, func(t *testing.T) {
			err := tc.run(nil)
			var mutation *piv.OperationError
			if !errors.As(err, &mutation) || mutation.Operation != tc.id || mutation.Stage != "validation" || mutation.Outcome != piv.NotSent || err.Error() != "adapters: session is required" {
				t.Fatalf("local validation = %#v, want named NotSent error", err)
			}
			card := emulator.NewCard()
			card.SetResponse(tc.header[1], nil, 0x63C2)
			err = tc.run(adapters.NewRuntime(adapters.NewSession(piv.NewClient(card)), nil))
			if !errors.As(err, &mutation) || mutation.Operation != tc.id || mutation.Stage != "write" || mutation.Outcome != piv.Unknown || !errors.Is(err, iso7816.StatusError(0x63C2)) {
				t.Fatalf("standard fallback = %#v, want named Unknown error with original status", err)
			}
			if len(card.TransmittedCommands) != 1 || !bytes.HasPrefix(card.TransmittedCommands[0], tc.header) {
				t.Fatalf("fallback commands = %X, want one with header %X", card.TransmittedCommands, tc.header)
			}
		})
	}
}

type legacyCompositeCredentialAdapter struct {
	*safenet.Adapter
}

func (*legacyCompositeCredentialAdapter) ChangePIN(session *adapters.Session, oldPIN, newPIN string) error {
	if err := session.Client.PutData(piv.ObjectCHUID, []byte{0x53, 0x00}); err != nil {
		return err
	}
	return session.Client.ChangePIN(oldPIN, newPIN)
}

func TestAdminUsesWholeAdapterMutationOutcome(t *testing.T) {
	for _, tc := range []struct {
		name    string
		adapter adapters.Adapter
		want    piv.Outcome
		stage   string
		writes  int
	}{
		{"legacy adapter embedding built-in", &legacyCompositeCredentialAdapter{safenet.NewAdapter()}, piv.Unknown, "adapter", 1},
		{"built-in", safenet.NewAdapter(), piv.NotSent, "write", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xDB, nil)
			blocked := errors.Join(errors.New("transport rejected frame"), iso7816.ErrNotTransmitted)
			card.RegisterINSHandler(0x24, func(*emulator.Card, []byte) ([]byte, error) { return nil, blocked })
			runtime := adapters.NewRuntime(adapters.NewSession(piv.NewClient(card)), tc.adapter)
			err := admin.ChangePIN(runtime, "123456", "654321")
			outcome, ok := err.(*piv.OperationError)
			if !ok || outcome.Operation != piv.OperationChangePIN || outcome.Outcome != tc.want || outcome.Stage != tc.stage || !errors.Is(err, blocked) {
				t.Fatalf("change PIN = %#v, want %v at %s with the original cause", err, tc.want, tc.stage)
			}
			if tc.writes != 0 {
				child, ok := outcome.Err.(*piv.OperationError)
				if !ok || child.Outcome != piv.NotSent || child.Error() != err.Error() {
					t.Fatalf("legacy child and error text were lost: %v", err)
				}
			}
			if len(card.TransmittedCommands) != tc.writes+1 || tc.writes != 0 && card.TransmittedCommands[0][1] != 0xDB {
				t.Fatalf("unexpected APDUs: %X", card.TransmittedCommands)
			}
		})
	}
}
