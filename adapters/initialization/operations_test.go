package initialization_test

import (
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/initialization"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type legacyInitializer struct {
	adapters.Adapter
}

func (legacyInitializer) DescribeInitialization(*adapters.Session) (adapters.InitializationRequirements, error) {
	return adapters.InitializationRequirements{SupportsProvisionIdentity: true}, nil
}

func (legacyInitializer) InitializeToken(session *adapters.Session, _ adapters.InitializeTokenParams) (*adapters.InitializationResult, error) {
	if err := session.Client.PutData(piv.ObjectCHUID, []byte{0x53, 0}); err != nil {
		return nil, err
	}
	return nil, session.Client.ChangePIN("123456", "654321")
}

func TestInitializationDoesNotUseAChildOutcome(t *testing.T) {
	card := emulator.NewCard()
	card.SetSuccessResponse(0xDB, nil)
	blocked := errors.Join(errors.New("transport rejected frame"), iso7816.ErrNotTransmitted)
	card.RegisterINSHandler(0x24, func(*emulator.Card, []byte) ([]byte, error) { return nil, blocked })
	runtime := adapters.NewRuntime(adapters.NewSession(piv.NewClient(card)), legacyInitializer{})
	_, err := initialization.InitializeTokenWithRuntime(runtime, adapters.InitializeTokenParams{ProvisionIdentity: true})
	outcome, ok := err.(*piv.OperationError)
	if !ok || outcome.Operation != "initialize-token" || outcome.Outcome != piv.Unknown || !errors.Is(err, blocked) {
		t.Fatalf("initialize = %#v, want Unknown with the original cause", err)
	}
	if len(card.TransmittedCommands) != 2 || card.TransmittedCommands[0][1] != 0xDB {
		t.Fatal("fixture did not perform preparation before the blocked frame")
	}
}
