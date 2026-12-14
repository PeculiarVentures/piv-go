package yubikey

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var wantManagementSelect = []byte{0, 0xA4, 0x04, 0, 8, 0xA0, 0, 0, 0x05, 0x27, 0x47, 0x11, 0x17, 0}
var wantPIVRestore = []byte{0, 0xA4, 0x04, 0, 11, 0xA0, 0, 0, 0x03, 0x08, 0, 0, 0x10, 0, 0x01, 0, 0}

type deviceInfoTestCard struct {
	*emulator.Card
	t               *testing.T
	selected        string
	pin, management bool
	begins, ends    int
	beginErr        error
	endErr          error
	endHook         func()
	versionReply    emulator.HandlerFunc
	selectReply     emulator.HandlerFunc
	restoreReply    emulator.HandlerFunc
	pageReply       emulator.HandlerFunc
}

func newDeviceInfoTestCard(t *testing.T) *deviceInfoTestCard {
	t.Helper()
	card := &deviceInfoTestCard{Card: emulator.NewCard(), t: t, selected: "piv", pin: true, management: true}
	card.RegisterINSHandler(0xFD, func(_ *emulator.Card, cmd []byte) ([]byte, error) {
		if card.selected != "piv" || !bytes.Equal(cmd, []byte{0, 0xFD, 0, 0}) {
			t.Fatalf("expected PIV GET VERSION in PIV, got %X in %s", cmd, card.selected)
		}
		if card.versionReply != nil {
			return card.versionReply(card.Card, cmd)
		}
		return emulator.BuildSuccessResponse([]byte{4, 2, 8}), nil
	})
	card.RegisterINSHandler(0xA4, func(_ *emulator.Card, cmd []byte) ([]byte, error) {
		card.pin, card.management = false, false
		switch {
		case bytes.Equal(cmd, wantManagementSelect):
			card.selected = "management"
			if card.selectReply != nil {
				return card.selectReply(card.Card, cmd)
			}
			return emulator.BuildSuccessResponse([]byte(sanitizedManagementSelect)), nil
		case bytes.Equal(cmd, wantPIVRestore):
			if card.restoreReply != nil {
				return card.restoreReply(card.Card, cmd)
			}
			card.selected = "piv"
			return emulator.BuildSuccessResponse(nil), nil
		default:
			t.Fatalf("unexpected SELECT %X", cmd)
			return nil, nil
		}
	})
	card.RegisterINSHandler(insGetDeviceInformation, func(_ *emulator.Card, cmd []byte) ([]byte, error) {
		if card.pageReply != nil {
			return card.pageReply(card.Card, cmd)
		}
		if card.selected != "management" || !bytes.Equal(cmd, []byte{0, 0x1D, 0, 0}) {
			t.Fatalf("expected READ CONFIG without Le, got %X in %s", cmd, card.selected)
		}
		return emulator.BuildSuccessResponse(deviceInformationFrame(
			[]byte{1, 1, 0x3F}, []byte{2, 4, 0x12, 0x34, 0x56, 0x78}, []byte{3, 1, 0x3F},
		)), nil
	})
	return card
}

func (c *deviceInfoTestCard) Begin() error {
	c.begins++
	if c.beginErr != nil {
		return c.beginErr
	}
	return c.Card.Begin()
}

func (c *deviceInfoTestCard) Transmit(command []byte) ([]byte, error) {
	if !c.InTransaction {
		c.t.Fatalf("command outside transaction: %X", command)
	}
	return c.Card.Transmit(command)
}

func (c *deviceInfoTestCard) DirectAPDUResponses(transport any) bool { return c == transport }

func (c *deviceInfoTestCard) End() error {
	c.ends++
	_ = c.Card.End()
	if c.endHook != nil {
		c.endHook()
	}
	return c.endErr
}

func TestReadDeviceInfoQualifiedPIVRoundTrip(t *testing.T) {
	for _, nested := range []bool{false, true} {
		t.Run(fmt.Sprintf("nested=%v", nested), func(t *testing.T) {
			card := newDeviceInfoTestCard(t)
			session := adapters.NewSession(piv.NewClient(card))
			var info DeviceInfo
			var err error
			read := func(client *piv.Client) error {
				info, err = NewAdapter().ReadDeviceInfo(t.Context(), adapters.NewSession(client))
				return err
			}
			if nested {
				err = session.Client.WithTransaction(t.Context(), read)
			} else {
				err = read(session.Client)
			}
			if err != nil || info.PIVVersion != "4.2.8" || info.FirmwareVersion != "4.2.8" ||
				info.FirmwareSource != DeviceFirmwareSelect || !info.HasSerial || info.Serial != 0x12345678 ||
				!info.HasUSBSupported || info.USBSupported != 0x3F || !info.HasUSBEnabled || info.USBEnabled != 0x3F ||
				info.HasFormFactor || info.FIPSCapable != nil || info.Model() != "" || info.ModelError == nil {
				t.Fatalf("device info=%+v error=%v", info, err)
			}
			want := [][]byte{{0, 0xFD, 0, 0}, wantManagementSelect, {0, 0x1D, 0, 0}, wantPIVRestore}
			if !slices.EqualFunc(card.TransmittedCommands, want, bytes.Equal) || card.begins != 1 || card.ends != 1 ||
				card.selected != "piv" || card.pin || card.management {
				t.Fatalf("selection=%s pin=%t management=%t begin/end=%d/%d APDUs=%X",
					card.selected, card.pin, card.management, card.begins, card.ends, card.TransmittedCommands)
			}
		})
	}
}

func TestReadDeviceInfoRejectsUnqualifiedVersionsBeforeSelect(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		sw   uint16
	}{
		{"NEO", []byte{1, 0, 4}, 0x9000},
		{"preview placeholder", []byte{0, 0, 1}, 0x9000},
		{"5.4.3 shared by ordinary and FIPS", []byte{5, 4, 3}, 0x9000},
		{"other version on same major", []byte{4, 2, 7}, 0x9000},
		{"trailing data", []byte{4, 2, 8, 0}, 0x9000},
		{"short version", []byte{4, 2}, 0x9000},
		{"continued version", []byte{4, 2, 8}, 0x6101},
		{"unsupported instruction", nil, 0x6D00},
		{"unsupported class", nil, 0x6E00},
		{"unsupported function", nil, 0x6A81},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := newDeviceInfoTestCard(t)
			card.versionReply = func(*emulator.Card, []byte) ([]byte, error) {
				return emulator.BuildResponse(tc.data, tc.sw), nil
			}
			session := adapters.NewSession(piv.NewClient(card))
			_, err := NewAdapter().ReadDeviceInfo(t.Context(), session)
			if !errors.Is(err, ErrDeviceInfoUnavailable) || errors.Is(err, ErrPIVRestore) {
				t.Fatalf("want unavailable before any switch, got %v", err)
			}
			if tc.sw>>8 != 0x61 && tc.sw != 0x9000 && !errors.Is(err, iso7816.StatusError(tc.sw)) {
				t.Fatalf("lost direct status %04X: %v", tc.sw, err)
			}
			if len(card.TransmittedCommands) != 1 || card.selected != "piv" || !card.pin || !card.management {
				t.Fatalf("denial disturbed the PIV session: %X", card.TransmittedCommands)
			}
			card.versionReply = nil
			err = session.Client.WithTransaction(t.Context(), func(client *piv.Client) error {
				_, err := NewAdapter().PIVVersion(adapters.NewSession(client))
				return err
			})
			if err != nil || len(card.TransmittedCommands) != 2 || card.TransmittedCommands[1][1] != 0xFD {
				t.Fatalf("next PIV read failed: %X, %v", card.TransmittedCommands, err)
			}
		})
	}
}

func TestReadDeviceInfoRejectsTruncatedVersionBeforeSelect(t *testing.T) {
	card := newDeviceInfoTestCard(t)
	card.versionReply = func(*emulator.Card, []byte) ([]byte, error) {
		return []byte{0x90}, nil
	}
	_, err := NewAdapter().ReadDeviceInfo(t.Context(), adapters.NewSession(piv.NewClient(card)))
	var short *iso7816.ResponseTooShortError
	if !errors.Is(err, ErrDeviceInfoUnavailable) || !errors.As(err, &short) ||
		short.Length != 1 || short.Error() != "iso7816: response too short (1 bytes)" || errors.Is(err, ErrPIVRestore) {
		t.Fatalf("want unavailable with the original parse error, got %v", err)
	}
	if len(card.TransmittedCommands) != 1 || card.selected != "piv" || !card.pin || !card.management {
		t.Fatalf("truncated response disturbed the PIV session: %X", card.TransmittedCommands)
	}
}

type versionContinuationCard struct{ piv.Card }

func (c versionContinuationCard) Transmit(command []byte) ([]byte, error) {
	response, err := c.Card.Transmit(command)
	if err != nil || command[1] != yubiKeyInsGetVersion || len(response) < 2 || response[len(response)-2] != 0x61 {
		return response, err
	}
	rest, err := c.Card.Transmit([]byte{0, 0xC0, 0, 0, response[len(response)-1]})
	return append(response[:len(response)-2], rest...), err
}

func TestReadDeviceInfoRejectsOpaqueVersionBeforeSelect(t *testing.T) {
	card := newDeviceInfoTestCard(t)
	card.versionReply = func(*emulator.Card, []byte) ([]byte, error) {
		return emulator.BuildResponse([]byte{4}, 0x6102), nil
	}
	card.SetSuccessResponse(0xC0, []byte{2, 8})
	session := adapters.NewSession(piv.NewClient(versionContinuationCard{card}))
	_, err := NewAdapter().ReadDeviceInfo(t.Context(), session)
	if !errors.Is(err, ErrDeviceInfoUnavailable) || errors.Is(err, ErrPIVRestore) {
		t.Fatalf("want unavailable before an applet switch, got %v", err)
	}
	if len(card.TransmittedCommands) != 2 || card.TransmittedCommands[1][1] != 0xC0 ||
		card.selected != "piv" || !card.pin || !card.management {
		t.Fatalf("opaque version disturbed selection or authentication: %X", card.TransmittedCommands)
	}
}

func TestReadDeviceInfoAttemptsRestoreAndPreservesErrors(t *testing.T) {
	transmissionErr := errors.New("test transport failure")
	endErr := errors.New("test end failure")
	parseCause := fmt.Errorf("test transport wrapped parse cause: %w", &iso7816.ResponseTooShortError{Length: 1})
	for _, tc := range []struct {
		name          string
		setup         func(*deviceInfoTestCard, context.CancelFunc)
		sw, restoreSW uint16
		cause         error
		restore       bool
		commands      []byte
	}{
		{name: "begin", setup: func(card *deviceInfoTestCard, _ context.CancelFunc) { card.beginErr = transmissionErr }, cause: transmissionErr},
		{name: "version transport", setup: func(card *deviceInfoTestCard, _ context.CancelFunc) {
			card.versionReply = func(*emulator.Card, []byte) ([]byte, error) { return nil, transmissionErr }
		}, cause: transmissionErr, commands: []byte{0xFD}},
		{name: "version transport with parse cause", setup: func(card *deviceInfoTestCard, _ context.CancelFunc) {
			card.versionReply = func(*emulator.Card, []byte) ([]byte, error) { return nil, parseCause }
		}, cause: parseCause, commands: []byte{0xFD}},
		{name: "other version status", setup: func(card *deviceInfoTestCard, _ context.CancelFunc) {
			card.versionReply = func(*emulator.Card, []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil
			}
		}, sw: iso7816.SwSecurityNotSatisfied, commands: []byte{0xFD}},
		{name: "version cancel", setup: func(card *deviceInfoTestCard, cancel context.CancelFunc) {
			card.versionReply = func(*emulator.Card, []byte) ([]byte, error) {
				cancel()
				return emulator.BuildSuccessResponse([]byte{4, 2, 8}), nil
			}
		}, cause: context.Canceled, commands: []byte{0xFD}},
		{name: "management SELECT rejected", setup: func(card *deviceInfoTestCard, _ context.CancelFunc) {
			card.selectReply = func(*emulator.Card, []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
			}
		}, sw: iso7816.SwFileNotFound, commands: []byte{0xFD, 0xA4, 0xA4}},
		{name: "page and restore status", setup: func(card *deviceInfoTestCard, _ context.CancelFunc) {
			card.pageReply = func(*emulator.Card, []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, iso7816.SwWrongData), nil
			}
			card.restoreReply = func(*emulator.Card, []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, iso7816.SwConditionsNotMet), nil
			}
		}, sw: iso7816.SwWrongData, restoreSW: iso7816.SwConditionsNotMet, restore: true, commands: []byte{0xFD, 0xA4, 0x1D, 0xA4}},
		{name: "cancel between pages", setup: func(card *deviceInfoTestCard, cancel context.CancelFunc) {
			card.pageReply = func(*emulator.Card, []byte) ([]byte, error) {
				cancel()
				return emulator.BuildSuccessResponse(deviceInformationFrame([]byte{0x10, 1, 1})), nil
			}
		}, cause: context.Canceled, restore: true, commands: []byte{0xFD, 0xA4, 0x1D, 0xA4}},
		{name: "end", setup: func(card *deviceInfoTestCard, _ context.CancelFunc) { card.endErr = endErr }, cause: endErr, commands: []byte{0xFD, 0xA4, 0x1D, 0xA4}},
		{name: "cancel during End", setup: func(card *deviceInfoTestCard, cancel context.CancelFunc) { card.endHook = cancel }, cause: context.Canceled, restore: true, commands: []byte{0xFD, 0xA4, 0x1D, 0xA4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := newDeviceInfoTestCard(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tc.setup(card, cancel)
			info, err := NewAdapter().ReadDeviceInfo(ctx, adapters.NewSession(piv.NewClient(card)))
			if err == nil || tc.sw != 0 && !errors.Is(err, iso7816.StatusError(tc.sw)) ||
				tc.restoreSW != 0 && !errors.Is(err, iso7816.StatusError(tc.restoreSW)) ||
				tc.cause != nil && !errors.Is(err, tc.cause) || errors.Is(err, ErrPIVRestore) != tc.restore ||
				errors.Is(err, ErrDeviceInfoUnavailable) || info.HasSerial {
				t.Fatalf("wrong device information failure: %+v, %v", info, err)
			}
			var end *piv.TransactionEndError
			if tc.cause == endErr && (!errors.As(err, &end) || !end.CallbackSucceeded) {
				t.Fatalf("missing transaction end error: %v", err)
			}
			if tc.restoreSW == 0 && card.selected != "piv" {
				t.Fatalf("restore did not execute before End: selected=%s", card.selected)
			}
			var instructions []byte
			for _, command := range card.TransmittedCommands {
				instructions = append(instructions, command[1])
			}
			if !bytes.Equal(instructions, tc.commands) || card.InTransaction || (card.beginErr == nil && card.ends != 1) {
				t.Fatalf("unexpected commands or transaction state: %X begin/end=%d/%d", card.TransmittedCommands, card.begins, card.ends)
			}
		})
	}
}

func TestReadDeviceInfoLeavesOpenSecureChannelSelected(t *testing.T) {
	// Reuse the secure-channel setup portion of the PIV transcript. Neither
	// a secure FD nor an unprotected APDU belongs after this prefix.
	var fixture struct {
		Root, EphemeralKey, HostID, RecordedAt string
		Exchanges                              []struct{ Command, Response string }
	}
	data, err := os.ReadFile("../../piv/testdata/sm-goodpiv-cs27.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	decode := func(raw string) []byte {
		value, err := hex.DecodeString(raw)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	root, err := x509.ParseCertificate(decode(fixture.Root))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	ephemeral, err := ecdh.P256().NewPrivateKey(decode(fixture.EphemeralKey))
	if err != nil {
		t.Fatal(err)
	}
	observedAt, err := time.Parse(time.RFC3339, fixture.RecordedAt)
	if err != nil {
		t.Fatal(err)
	}
	card := emulator.NewCard()
	for _, exchange := range fixture.Exchanges {
		command, response := decode(exchange.Command), decode(exchange.Response)
		card.RegisterPrefixHandler(command, func(_ *emulator.Card, _ []byte) ([]byte, error) { return response, nil })
	}
	err = piv.NewClient(card).WithTransaction(t.Context(), func(scoped *piv.Client) error {
		if err := scoped.Select(); err != nil {
			return err
		}
		secure, err := scoped.OpenSecureMessaging(piv.SecureMessagingOptions{
			Roots: roots, HostID: decode(fixture.HostID), CurrentTime: observedAt, EphemeralKey: ephemeral,
		})
		if err != nil {
			return err
		}
		commands := len(card.TransmittedCommands)
		for _, client := range []*piv.Client{secure, scoped} {
			_, err := NewAdapter().ReadDeviceInfo(t.Context(), adapters.NewSession(client))
			if !errors.Is(err, ErrDeviceInfoUnavailable) || errors.Is(err, ErrPIVRestore) || len(card.TransmittedCommands) != commands {
				t.Fatalf("read tried to use or switch an open secure channel: %v", err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
