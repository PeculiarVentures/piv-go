package yubikey

import (
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestManagementKeyStatusUnsupportedMetadata(t *testing.T) {
	for _, sw := range []uint16{iso7816.SwInsNotSupported, iso7816.SwClaNotSupported} {
		card := emulator.NewCard()
		card.SetResponse(0xF7, nil, sw)
		status, err := NewAdapter().ManagementKeyStatus(newSlotDescriptionSession(card))
		want := adapters.ManagementKeyStatus{
			RetriesLeft: adapters.UnlimitedRetries, MaxRetries: adapters.UnlimitedRetries,
			DefaultReason: piv.DefaultReasonUnsupported,
		}
		if err != nil || status != want {
			t.Fatalf("GET METADATA %04X: status=%+v err=%v, want unlimited retries", sw, status, err)
		}
		if len(card.TransmittedCommands) != 1 || card.TransmittedCommands[0][3] != byte(piv.SlotManagement) {
			t.Fatalf("status must issue only one management metadata read: %X", card.TransmittedCommands)
		}
	}
}

func TestInspectionMetadataFailuresRemainErrors(t *testing.T) {
	transportErr := errors.New("test transport failure")
	for _, tc := range []struct {
		name         string
		data         []byte
		sw           uint16
		transportErr error
	}{
		{name: "security status", sw: iso7816.SwSecurityNotSatisfied},
		{name: "missing metadata", sw: iso7816.SwReferencedDataNotFound},
		{name: "malformed TLV", data: []byte{0x01}, sw: iso7816.SwSuccess},
		{name: "transport", transportErr: transportErr},
	} {
		for _, operation := range []string{"mgm", "pin", "puk", "public-key"} {
			t.Run(tc.name+"/"+operation, func(t *testing.T) {
				card := emulator.NewCard()
				card.RegisterINSHandler(0xF7, func(_ *emulator.Card, _ []byte) ([]byte, error) {
					if tc.transportErr != nil {
						return nil, tc.transportErr
					}
					return emulator.BuildResponse(tc.data, tc.sw), nil
				})
				// Valid fallback material must not hide a metadata failure.
				setYubiKeySlotObjectResponse(t, card, piv.SlotAuthentication, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, yubiKeyTestPoint(t)))))
				card.SetResponse(0x20, nil, 0x63C3)
				session := newSlotDescriptionSession(card)
				adapter := NewAdapter()
				var err error
				switch operation {
				case "mgm":
					_, err = adapter.ManagementKeyStatus(session)
				case "pin":
					_, err = adapter.PINStatus(session, piv.PINTypeCard)
				case "puk":
					_, err = adapter.PINStatus(session, piv.PINTypePUK)
				case "public-key":
					_, err = adapter.ReadPublicKey(session, piv.SlotAuthentication)
				}
				if err == nil {
					t.Fatal("expected metadata failure, got nil")
				}
				if malformed := errors.Is(err, piv.ErrMalformedPublicObject); malformed != (tc.sw == iso7816.SwSuccess) {
					t.Fatalf("only a malformed success response should classify as malformed, got %v", err)
				}
				if operation == "public-key" && tc.sw == iso7816.SwReferencedDataNotFound {
					if !errors.Is(err, piv.ErrPublicKeyConflict) || errors.Is(err, piv.ErrPublicKeyNotFound) || len(card.TransmittedCommands) != 3 {
						t.Fatalf("authoritative absence must expose stale evidence as a conflict: err=%v commands=%X", err, card.TransmittedCommands)
					}
					return
				}
				if tc.transportErr != nil && !errors.Is(err, tc.transportErr) {
					t.Fatalf("transport cause lost: %v", err)
				}
				if tc.sw != 0 && tc.sw != iso7816.SwSuccess && !iso7816.IsStatus(err, tc.sw) {
					t.Fatalf("status cause lost: %v", err)
				}
				if len(card.TransmittedCommands) != 1 || card.TransmittedCommands[0][1] != 0xF7 {
					t.Fatalf("metadata error must stop fallback: %X", card.TransmittedCommands)
				}
			})
		}
	}
}

func TestPINStatusFallbackUsesOnlyEmptyStatusProbe(t *testing.T) {
	for _, f7Status := range []uint16{iso7816.SwInsNotSupported, iso7816.SwClaNotSupported} {
		for _, tc := range []struct {
			ref      piv.PINType
			sw       uint16
			retries  int
			verified bool
			blocked  bool
		}{
			{ref: piv.PINTypeCard, sw: 0x63C3, retries: 3},
			{ref: piv.PINTypeCard, sw: iso7816.SwSuccess, retries: adapters.UnknownRetries, verified: true},
			{ref: piv.PINTypeCard, sw: iso7816.SwAuthBlocked, blocked: true},
			{ref: piv.PINTypePUK, sw: iso7816.SwReferencedDataNotFound, retries: adapters.UnknownRetries},
			{ref: piv.PINTypePUK, sw: iso7816.SwWrongData, retries: adapters.UnknownRetries},
		} {
			t.Run(fmt.Sprintf("%04X/%02X/%04X", f7Status, tc.ref, tc.sw), func(t *testing.T) {
				card := emulator.NewCard()
				card.SetResponse(0xF7, nil, f7Status)
				card.SetResponse(0x20, nil, tc.sw)
				status, err := NewAdapter().PINStatus(newSlotDescriptionSession(card), tc.ref)
				want := adapters.PINStatus{
					Type: tc.ref, RetriesLeft: tc.retries, MaxRetries: adapters.UnknownRetries,
					Blocked: tc.blocked, Verified: tc.verified, DefaultReason: piv.DefaultReasonUnsupported,
				}
				if err != nil || status != want {
					t.Fatalf("status %+v, error %v; want %+v", status, err, want)
				}
				if len(card.TransmittedCommands) != 2 {
					t.Fatalf("expected metadata and status reads: %X", card.TransmittedCommands)
				}
				probe, err := iso7816.ParseCommand(card.TransmittedCommands[1])
				if err != nil || probe.Cla != 0 || probe.Ins != 0x20 || probe.P1 != 0 || probe.P2 != byte(tc.ref) || len(probe.Data) != 0 {
					t.Fatalf("status probe must be an empty VERIFY, got %+v err=%v", probe, err)
				}
			})
		}
	}
}

func TestPublicKeyFallbackReadsSharedObjectOnce(t *testing.T) {
	for _, sw := range []uint16{iso7816.SwInsNotSupported, iso7816.SwClaNotSupported} {
		card := emulator.NewCard()
		card.SetResponse(0xF7, nil, sw)
		setYubiKeySlotObjectResponse(t, card, piv.SlotAuthentication, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t))))
		key, err := NewAdapter().ReadPublicKey(newSlotDescriptionSession(card), piv.SlotAuthentication)
		if err != nil || key == nil {
			t.Fatalf("certificate fallback: key=%v err=%v", key, err)
		}
		if len(card.TransmittedCommands) != 3 || card.TransmittedCommands[1][1] != 0xCB || card.TransmittedCommands[2][1] != 0xCB {
			t.Fatalf("expected one read of each public object after metadata: %X", card.TransmittedCommands)
		}
	}
}

func TestPublicKeyFallbackPreservesMalformedTemplateError(t *testing.T) {
	card := emulator.NewCard()
	inner := append(iso7816.EncodeTLV(0x7F49, []byte{0x86}), iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t))...)
	setYubiKeySlotObjectResponse(t, card, piv.SlotAuthentication, iso7816.EncodeTLV(0x53, inner))
	if key, err := NewAdapter().ReadPublicKey(newSlotDescriptionSession(card), piv.SlotAuthentication); err == nil || key != nil {
		t.Fatalf("malformed template must not be hidden by certificate fallback: key=%v err=%v", key, err)
	}
}

func TestPublicKeyReadDoesNotFallbackAfterMetadataContinuationFailure(t *testing.T) {
	for _, sw := range []uint16{iso7816.SwFileNotFound, iso7816.SwReferencedDataNotFound, iso7816.SwInsNotSupported, iso7816.SwClaNotSupported} {
		t.Run(fmt.Sprintf("%04X", sw), func(t *testing.T) {
			card := emulator.NewCard()
			card.SetResponse(0xF7, nil, 0x6101)
			card.SetResponse(0xC0, nil, sw)
			// Even valid public storage cannot substitute for a failed metadata exchange.
			setYubiKeySlotObjectResponse(t, card, piv.SlotAuthentication, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t))))

			key, err := NewAdapter().ReadPublicKey(newSlotDescriptionSession(card), piv.SlotAuthentication)
			if key != nil || !errors.Is(err, iso7816.StatusError(sw)) || errors.Is(err, piv.ErrPublicKeyNotFound) {
				t.Fatalf("key = %v, error = %v, want continuation failure %04X", key, err, sw)
			}
			if findCommand(card, 0xCB) != nil {
				t.Fatalf("failed GET METADATA triggered a GET DATA fallback: %X", card.TransmittedCommands)
			}
		})
	}
}

func TestSlotPublicReadsRetainUnqualifiedStatuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		tag  uint
		slot piv.Slot
		sw   uint16
	}{
		{name: "standard", tag: 0x5FC105, slot: piv.SlotAuthentication, sw: iso7816.SwFileNotFound},
		{name: "standalone file not found", tag: 0x5FFF9A, slot: piv.SlotAuthentication, sw: iso7816.SwReferencedDataNotFound},
		{name: "standalone wrong data", tag: 0x5FFF9A, slot: piv.SlotAuthentication, sw: iso7816.SwWrongData},
		{name: "standalone unsupported", tag: 0x5FFF9A, slot: piv.SlotAuthentication, sw: iso7816.SwInsNotSupported},
		{name: "attestation", tag: yubiKeyObjectAttestation, slot: SlotAttestation, sw: iso7816.SwWrongData},
	} {
		for _, source := range []string{"direct", "continuation", "transport"} {
			t.Run(tc.name+"/"+source, func(t *testing.T) {
				card := emulator.NewCard()
				card.SetSuccessResponse(0xF7, encodeSlotMetadataTLV(piv.AlgECCP256, false, yubiKeyTestPoint(t)))
				card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
				wantCause := iso7816.StatusError(tc.sw)
				wantState := adapters.SlotStateError
				switch source {
				case "direct":
					setYubiKeyDataResponse(card, tc.tag, nil, tc.sw)
					wantCause, wantState = nil, adapters.SlotStateAbsent
				case "continuation":
					setYubiKeyDataResponse(card, tc.tag, nil, 0x6101)
					card.SetResponse(0xC0, nil, tc.sw)
				case "transport":
					wantCause = fmt.Errorf("GET DATA transport: %w", wantCause)
					card.RegisterPrefixHandler(yubiKeyGetDataPrefix(tc.tag), func(*emulator.Card, []byte) ([]byte, error) {
						return nil, wantCause
					})
				}

				d, err := NewAdapter().DescribeSlot(newSlotDescriptionSession(card), tc.slot)
				if err != nil {
					t.Fatal(err)
				}
				gotState, gotErr := d.CertState, d.CertError
				if tc.tag == 0x5FFF9A {
					gotState, gotErr = d.StandaloneKeyState, d.StandaloneKeyError
				}
				if gotState != wantState || !errors.Is(gotErr, wantCause) || !errors.Is(d.PublicKeyError, wantCause) {
					t.Fatalf("description = %+v, want state %s and cause %v", d, wantState, wantCause)
				}
			})
		}
	}
}
