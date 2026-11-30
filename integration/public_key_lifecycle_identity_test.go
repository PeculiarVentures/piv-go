package integration_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func withVerifiedLifecycleSession(session *adapters.Session, adapter adapters.Adapter, serial string, operation func(*adapters.Session)) error {
	return session.WithTransaction(func(scoped *adapters.Session) error {
		actual, err := adapters.ReadSerialNumberWithSession(scoped, adapter)
		if err != nil {
			return fmt.Errorf("verify %s serial on connected card: %w", adapter.Name(), err)
		}
		if len(actual) == 0 {
			return fmt.Errorf("%s serial is unavailable on connected card", adapter.Name())
		}
		if adapter.Name() == "safenet" {
			expected, err := hex.DecodeString(serial)
			if err != nil || !bytes.Equal(actual, expected) {
				return errors.New("SafeNet serial does not match the connected card")
			}
			if err := scoped.Client.Select(); err != nil {
				return fmt.Errorf("restore PIV after reading SafeNet serial: %w", err)
			}
		} else if !lifecycleYubiKeySerialMatches(actual, serial) {
			return errors.New("YubiKey serial does not match the connected card")
		}
		operation(scoped)
		return nil
	})
}

func TestLifecycleIdentityIsCheckedOnEveryNEOConnection(t *testing.T) {
	const expected = "258"
	adapter := yubikey.NewAdapter()
	for _, tc := range []struct {
		name       string
		serial     []byte
		restoreErr bool
		want       error
	}{
		{name: "expected card", serial: []byte{0, 0, 1, 2}},
		{name: "replacement in same reader", serial: []byte{0, 0, 1, 3}},
		{name: "serial unavailable", want: yubikey.ErrSerialNumberUnavailable},
		{name: "failed applet restoration", serial: []byte{0, 0, 1, 2}, restoreErr: true, want: yubikey.ErrPIVRestore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.SetResponse(0xF8, nil, iso7816.SwInsNotSupported)
			card.SetSuccessResponse(0x01, tc.serial)
			card.SetSuccessResponse(0xDB, nil)
			var otpRead bool
			card.RegisterPrefixHandler([]byte{0x00, 0x01, 0x10, 0x00}, func(c *emulator.Card, _ []byte) ([]byte, error) {
				if !c.InTransaction {
					t.Error("OTP serial read outside the mutation transaction")
				}
				otpRead = true
				return nil, emulator.ErrUnhandled
			})
			card.RegisterINSHandler(0xA4, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				if otpRead && tc.restoreErr {
					return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
				}
				return nil, emulator.ErrUnhandled
			})
			session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName("YubiKey NEO Test"))
			wantWrite := !tc.restoreErr && lifecycleYubiKeySerialMatches(tc.serial, expected)
			requireLifecycleMutationGuard(t, session, card, adapter, expected, wantWrite, tc.want)
			if !otpRead {
				t.Fatal("PIV serial rejection did not reach the OTP fallback")
			}
		})
	}
}

func TestLifecycleIdentityRequiresSafeNetPIVRestoration(t *testing.T) {
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	card.SetSuccessResponse(0xCA, []byte{0, 0, 2, 0xAB, 0xCD})
	card.EnqueueResponse(0xA4, nil, iso7816.SwSuccess) // Initial PIV selection.
	card.EnqueueResponse(0xA4, nil, iso7816.SwSuccess) // Vendor applet selection.
	card.EnqueueResponse(0xA4, nil, iso7816.SwFileNotFound)
	session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName("SafeNet Fusion Test"))
	requireLifecycleMutationGuard(t, session, card, safenet.NewAdapter(), "abcd", false, iso7816.StatusError(iso7816.SwFileNotFound))
}

func requireLifecycleMutationGuard(t *testing.T, session *adapters.Session, card *emulator.Card, adapter adapters.Adapter, serial string, wantWrite bool, wantErr error) {
	t.Helper()
	err := withVerifiedLifecycleSession(session, adapter, serial, func(scoped *adapters.Session) {
		if !card.InTransaction {
			t.Error("mutation ran outside the identity check transaction")
		}
		if err := scoped.Client.DeleteCertificate(piv.SlotSignature); err != nil {
			t.Errorf("emulated certificate clear: %v", err)
		}
	})
	if (err == nil) != wantWrite || wantErr != nil && !errors.Is(err, wantErr) {
		t.Fatalf("identity guard error = %v, want write=%t and error %v", err, wantWrite, wantErr)
	}
	if card.InTransaction {
		t.Fatal("identity guard left the card locked")
	}
	var wrote bool
	for _, command := range card.TransmittedCommands {
		switch command[1] {
		case 0xA4, 0xF8, 0x01, 0xCA:
			continue
		case 0xDB:
			wrote = true
		default:
			t.Errorf("unexpected APDU %X", command)
		}
	}
	if wrote != wantWrite {
		t.Fatalf("transmitted a changing APDU = %t, want %t", wrote, wantWrite)
	}
}
