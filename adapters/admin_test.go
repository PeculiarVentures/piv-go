package adapters_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	adaptercore "github.com/PeculiarVentures/piv-go/adapters"
	adapteradmin "github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/piv"

	"github.com/PeculiarVentures/piv-go/emulator"
)

func TestReadPINStatusFallsBackToClient(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetResponse(0x20, nil, 0x63C2)

	status, err := adapteradmin.ReadPINStatus(adaptercore.NewRuntime(adaptercore.NewSession(piv.NewClient(mock)), nil), piv.PINTypeCard)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status.RetriesLeft != 2 {
		t.Fatalf("unexpected status: %+v", status)
	}
}

func TestReadManagementKeyStatusUnsupportedIsTyped(t *testing.T) {
	runtime := adaptercore.NewRuntime(adaptercore.NewSession(piv.NewClient(emulator.NewCard())), nil)
	_, err := adapteradmin.ReadManagementKeyStatus(runtime)
	if !errors.Is(err, adaptercore.ErrManagementKeyStatusUnsupported) {
		t.Fatalf("expected typed unsupported status, got %v", err)
	}
}

func TestChangePINFallsBackToClient(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0x24, nil)

	err := adapteradmin.ChangePIN(adaptercore.NewRuntime(adaptercore.NewSession(piv.NewClient(mock)), nil), "123456", "654321")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := mock.TransmittedCommands[0]; !bytes.Equal(got[:4], []byte{0x00, 0x24, 0x00, 0x80}) {
		t.Fatalf("unexpected APDU: %X", got)
	}
}

func TestChangeManagementKeyRequiresCapability(t *testing.T) {
	err := adapteradmin.ChangeManagementKey(adaptercore.NewRuntime(adaptercore.NewSession(piv.NewClient(emulator.NewCard())), nil), piv.AlgAES128, make([]byte, 16))
	if err == nil {
		t.Fatal("expected unsupported capability error")
	}
}

func TestResetTokenFallsBackToClient(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xFB, nil)

	err := adapteradmin.ResetToken(adaptercore.NewRuntime(adaptercore.NewSession(piv.NewClient(mock)), nil), adaptercore.ResetTokenParams{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := mock.TransmittedCommands[0]; !bytes.Equal(got, []byte{0x00, 0xFB, 0x00, 0x00}) {
		t.Fatalf("unexpected APDU: %X", got)
	}
}

func TestChangeManagementKeyRejectsInvalidInputBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		name      string
		algorithm byte
		key       []byte
	}{
		{"missing algorithm", 0, make([]byte, 16)},
		{"unknown algorithm", piv.AlgECCP256, make([]byte, 16)},
		{"wrong AES length", piv.AlgAES192, make([]byte, 16)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adapter := managementDispatchAdapter{}
			card := emulator.NewCard()
			runtime := adaptercore.NewRuntime(adaptercore.NewSession(piv.NewClient(card)), adapter)
			if err := adapteradmin.PreflightManagementKeyChange(context.Background(), runtime, tc.algorithm, tc.key, true); err == nil {
				t.Fatal("preflight accepted an invalid management key")
			}
			if err := adapteradmin.ChangeManagementKey(runtime, tc.algorithm, tc.key); err == nil {
				t.Fatal("ordinary dispatch accepted an invalid management key")
			}
			if err := adapteradmin.ChangeManagementKeyWithTouch(runtime, tc.algorithm, tc.key, true); err == nil {
				t.Fatal("touch dispatch accepted an invalid management key")
			}
			if len(card.TransmittedCommands) != 0 {
				t.Fatal("invalid management key reached the card")
			}
		})
	}
}

type managementDispatchAdapter struct{ testAdapter }

func (managementDispatchAdapter) ChangePIN(*adaptercore.Session, string, string) error {
	panic("unexpected PIN rotation")
}

func (managementDispatchAdapter) ChangePUK(*adaptercore.Session, string, string) error {
	panic("unexpected PUK rotation")
}

func (managementDispatchAdapter) ChangeManagementKey(*adaptercore.Session, byte, []byte) error {
	panic("invalid management key reached adapter")
}

func (managementDispatchAdapter) ChangeManagementKeyWithTouch(*adaptercore.Session, byte, []byte, bool) error {
	panic("invalid management key reached touch adapter")
}
