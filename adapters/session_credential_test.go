package adapters

import (
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type managementRejectionTestAdapter struct {
	Adapter
	classify func(uint16, piv.CredentialStep, error) error
}

func (a managementRejectionTestAdapter) ClassifyManagementKeyRejection(sw uint16, step piv.CredentialStep, err error) error {
	return a.classify(sw, step, err)
}

func TestSessionChecksManagementKeyRejectionAdapterResult(t *testing.T) {
	valid := func(err error) *piv.CredentialRejectedError {
		return &piv.CredentialRejectedError{
			Kind: piv.CredentialManagementKey, Step: piv.CredentialStepVerify, RetriesLeft: -1, Err: err,
		}
	}
	for _, tc := range []struct {
		name     string
		classify func(error) error
		wantType bool
	}{
		{"valid", func(err error) error { return valid(err) }, true},
		{"unchanged", func(err error) error { return err }, false},
		{"other type", func(err error) error { return fmt.Errorf("replacement: %w", valid(err)) }, false},
		{"wrong kind", func(err error) error {
			r := valid(err)
			r.Kind = piv.CredentialPIN
			return r
		}, false},
		{"wrong step", func(err error) error {
			r := valid(err)
			r.Step = piv.CredentialStepNewManagementKey
			return r
		}, false},
		{"missing original cause", func(error) error { return valid(iso7816.StatusError(0x6982)) }, false},
		{"nil result", func(error) error { return nil }, false},
		{"nil rejection", func(error) error { return (*piv.CredentialRejectedError)(nil) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, make([]byte, 16)))
			card.EnqueueResponse(0x87, challenge, iso7816.SwSuccess)
			card.EnqueueResponse(0x87, nil, iso7816.SwSecurityNotSatisfied)
			session := NewSession(piv.NewClient(card), WithManagementCredentials(piv.AlgAES128, make([]byte, 16)))
			var original error
			calls := 0
			adapter := managementRejectionTestAdapter{classify: func(sw uint16, step piv.CredentialStep, err error) error {
				calls++
				if sw != iso7816.SwSecurityNotSatisfied || step != piv.CredentialStepVerify {
					t.Fatalf("classifier input = %04X, step %v", sw, step)
				}
				original = err
				return tc.classify(err)
			}}
			err := session.AuthenticateManagementKey(adapter)
			if calls != 1 || len(card.TransmittedCommands) != 2 {
				t.Fatalf("called classifier %d times and sent %d APDUs", calls, len(card.TransmittedCommands))
			}
			var rejection *piv.CredentialRejectedError
			if errors.As(err, &rejection) != tc.wantType {
				t.Fatalf("error = %v, want typed rejection: %t", err, tc.wantType)
			}
			if tc.wantType {
				if !errors.Is(err, original) {
					t.Fatalf("typed error = %v, want original cause %v", err, original)
				}
			} else if err != original {
				t.Fatalf("error = %v, want original error %v", err, original)
			}
			if !errors.Is(err, iso7816.StatusError(0x6982)) || err.Error() != "piv: management authenticate: iso7816: status 6982: security status not satisfied" {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestSessionIgnoresManagementWitnessInTransportError(t *testing.T) {
	card := emulator.NewCard()
	challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, make([]byte, 16)))
	card.EnqueueResponse(0x87, challenge, iso7816.SwSuccess)
	card.EnqueueResponse(0x87, nil, iso7816.SwSecurityNotSatisfied)
	key := make([]byte, 16)
	previous := piv.NewClient(card).AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, key)

	card = emulator.NewCard()
	card.RegisterINSHandler(0x87, func(_ *emulator.Card, command []byte) ([]byte, error) {
		if len(command) > 7 && command[7] == 0x81 {
			return emulator.BuildSuccessResponse(challenge), nil
		}
		return nil, previous
	})
	session := NewSession(piv.NewClient(card), WithManagementCredentials(piv.AlgAES128, key))
	adapter := managementRejectionTestAdapter{classify: func(uint16, piv.CredentialStep, error) error {
		t.Fatal("classifier saw the previous call's response")
		return nil
	}}
	err := session.AuthenticateManagementKey(adapter)
	if !errors.Is(err, previous) || !errors.Is(err, iso7816.StatusError(0x6982)) || len(card.TransmittedCommands) != 2 {
		t.Fatalf("transport error = %v after %d APDUs", err, len(card.TransmittedCommands))
	}
}
