package yubikey

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapteradmin "github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// YubiKey 4 (FW 4.2.8) answers the PUK VERIFY status probe (00 20 00 81)
// with 6A80 instead of 6A88. The PUK-only fallback must treat it as
// unknown retries, not an error, so CLI layers never see it as usage-error.
func TestYubiKeyAdapterPUKStatus6A80(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetResponse(0x20, nil, 0x6A80)

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "Yubico YubiKey OTP+FIDO+CCID"}
	adpt := NewAdapter()

	status, err := adapteradmin.ReadPINStatus(adapters.NewRuntime(session, adpt), piv.PINTypePUK)
	if err != nil {
		t.Fatalf("expected no error for 6A80 puk status fallback, got %v", err)
	}
	if status.RetriesLeft != -1 || status.MaxRetries != -1 {
		t.Fatalf("expected unknown retries and limit (-1), got %+v", status)
	}
	if status.Type != piv.PINTypePUK {
		t.Fatalf("expected PUK status type, got %v", status.Type)
	}
}

// PIN (0x80) 6A80 must still surface as an error; the graceful fallback is
// PUK-only so genuine wrong-data failures are not masked.
func TestYubiKeyAdapterPINStatus6A80StillErrors(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetResponse(0x20, nil, 0x6A80)

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "Yubico YubiKey OTP+FIDO+CCID"}
	adpt := NewAdapter()

	_, err := adapteradmin.ReadPINStatus(adapters.NewRuntime(session, adpt), piv.PINTypeCard)
	if err == nil {
		t.Fatal("expected error for 6A80 PIN status probe, got nil")
	}
	if !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("expected 6A80 wrong-data error, got %v", err)
	}
}

func TestYubiKeyAdapterPUKFallbackPreservesProbeFailures(t *testing.T) {
	transport := fmt.Errorf("transport: %w", iso7816.StatusError(iso7816.SwWrongData))
	for _, tc := range []struct {
		name     string
		initial  uint16
		followup uint16
		failure  error
	}{
		{name: "direct legacy unavailability", initial: 0x6A88},
		{name: "continuation unavailable", initial: 0x6101, followup: 0x6A88, failure: iso7816.StatusError(0x6A88)},
		{name: "continuation retry status", initial: 0x6101, followup: 0x63C2, failure: iso7816.StatusError(0x63C2)},
		{name: "transport wrapping a status", failure: transport},
		{name: "canceled", failure: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetResponse(0xF7, nil, iso7816.SwInsNotSupported)
			if tc.initial == 0 {
				card.RegisterINSHandler(0x20, func(*emulator.Card, []byte) ([]byte, error) { return nil, tc.failure })
			} else {
				card.SetResponse(0x20, nil, tc.initial)
				card.SetResponse(0xC0, nil, tc.followup)
			}
			session := adapters.NewSession(piv.NewClient(card))
			status, err := adapteradmin.ReadPINStatus(adapters.NewRuntime(session, NewAdapter()), piv.PINTypePUK)
			if !errors.Is(err, tc.failure) {
				t.Fatalf("PUK error = %v, want %v", err, tc.failure)
			}
			if err == nil && (status.RetriesLeft != -1 || status.MaxRetries != -1 || status.DefaultReason != piv.DefaultReasonUnsupported) {
				t.Fatalf("PUK status = %+v, want unavailable retries and factory observation", status)
			}
			if sw, ok := piv.CommandResponseStatus(err); ok {
				t.Fatalf("probe failure reported a direct VERIFY status: %04X", sw)
			}
			wantCommands := 2
			if tc.followup != 0 {
				wantCommands++
			}
			if len(card.TransmittedCommands) != wantCommands {
				t.Fatalf("commands = %X, want %d APDUs", card.TransmittedCommands, wantCommands)
			}
		})
	}
}
