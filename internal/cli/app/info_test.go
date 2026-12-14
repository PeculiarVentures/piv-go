package app

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type fakeAdapter struct {
	name string
}

func (a fakeAdapter) Name() string {
	return a.name
}

func (a fakeAdapter) MatchReader(readerName string) bool {
	return false
}

func TestFormatSerial_YubiKey(t *testing.T) {
	adapter := fakeAdapter{name: "yubikey"}
	serial := []byte{0x01, 0x98, 0x24, 0x66}
	got := formatSerial(adapter, serial)
	want := "26748006"
	if got != want {
		t.Fatalf("unexpected serial formatting for yubikey: got %q, want %q", got, want)
	}
}

func TestFormatSerial_SafeNet(t *testing.T) {
	adapter := fakeAdapter{name: "safenet"}
	serial := []byte("548TPK73")
	got := formatSerial(adapter, serial)
	want := "548TPK73"
	if got != want {
		t.Fatalf("unexpected serial formatting for safenet: got %q, want %q", got, want)
	}
}

func TestSanitizeDisplayBytes_RemovesInvalidUtf8(t *testing.T) {
	got := sanitizeDisplayBytes([]byte{'A', 0x00, 'B', 0xFF, 'C'})
	want := "ABC"
	if got != want {
		t.Fatalf("unexpected sanitized display bytes: got %q, want %q", got, want)
	}
}

func TestRenderInfo_ShowsChuid(t *testing.T) {
	result := InfoResult{
		Label:  "IDPrime PIV #548TPK73",
		Serial: "548TPK73",
		CHUID: adapters.CHUID{
			FASCN:      "AABBCCDD",
			GUID:       "11223344556677889900AABBCCDDEEFF",
			Expiration: "20360401",
		},
	}
	buf := bytes.Buffer{}
	(&Formatter{}).renderInfo(&buf, TargetSummary{Reader: "SafeNet eToken Fusion", Adapter: "safenet"}, result)
	got := buf.String()
	if !strings.Contains(got, "FASC-N: AABBCCDD") || !strings.Contains(got, "GUID: 11223344556677889900AABBCCDDEEFF") || !strings.Contains(got, "Expiration: 20360401") {
		t.Fatalf("expected CHUID components in output, got %q", got)
	}
}

func TestInfoSafeNetCHUIDWarningsDependOnStatusOrigin(t *testing.T) {
	const reader = "SafeNet eToken Fusion"
	getStandard := []byte{0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02}
	getAlias := []byte{0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0xFF, 0xF3, 0x02}
	for _, tc := range []struct {
		name           string
		adapter        string
		standardSW     uint16
		standardErr    error
		aliasSW        uint16
		continuationSW uint16
		wantWarning    bool
	}{
		{name: "direct alias wrong data", standardSW: iso7816.SwWrongData, aliasSW: iso7816.SwWrongData},
		{name: "direct alias file not found", standardSW: iso7816.SwWrongData, aliasSW: iso7816.SwFileNotFound},
		{name: "direct standard referenced data not found", standardSW: iso7816.SwReferencedDataNotFound},
		{name: "direct alias referenced data not found", standardSW: iso7816.SwWrongData, aliasSW: iso7816.SwReferencedDataNotFound},
		{name: "standard continuation file not found", standardSW: 0x6103,
			continuationSW: iso7816.SwFileNotFound, wantWarning: true},
		{name: "alias continuation referenced data not found", standardSW: iso7816.SwWrongData, aliasSW: 0x6103,
			continuationSW: iso7816.SwReferencedDataNotFound, wantWarning: true},
		{name: "transport failure wraps file not found",
			standardErr: fmt.Errorf("test transport error: %w", iso7816.StatusError(iso7816.SwFileNotFound)), wantWarning: true},
		{name: "standard adapter retains its warning policy", adapter: "standard", standardSW: 0x6103,
			continuationSW: iso7816.SwFileNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			stubSelect(card)
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			card.SetResponse(0xC0, nil, tc.continuationSW)
			card.RegisterPrefixHandler(getStandard, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, tc.standardSW), tc.standardErr
			})
			card.RegisterPrefixHandler(getAlias, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, tc.aliasSW), nil
			})
			info := NewInfoService(newPQCResolver(card, reader))
			response, err := info.Info(t.Context(), InfoRequest{
				Global: GlobalOptions{Reader: reader, Adapter: tc.adapter}, Sections: []string{"summary"},
			})
			if err != nil {
				t.Fatal(err)
			}
			var hasWarning bool
			for _, warning := range response.Warnings {
				hasWarning = hasWarning || warning.Code == "chuid-read-failed"
			}
			if hasWarning != tc.wantWarning {
				t.Fatalf("warnings = %+v, want CHUID read warning %v", response.Warnings, tc.wantWarning)
			}
		})
	}
}

func TestRenderInfo_ShowsMGMRetriesUnknown(t *testing.T) {
	result := InfoResult{
		Credentials: CredentialsView{
			MGM: CredentialStatus{Supported: true, RetriesRemaining: adapters.UnknownRetries},
		},
	}
	buf := bytes.Buffer{}
	(&Formatter{}).renderInfo(&buf, TargetSummary{Reader: "SafeNet eToken Fusion", Adapter: "safenet"}, result)
	got := buf.String()
	if !strings.Contains(got, "MGM retries remaining: unknown") {
		t.Fatalf("expected MGM unknown retries output, got %q", got)
	}
}

func TestRenderInfo_ShowsMGMRetriesUnlimited(t *testing.T) {
	result := InfoResult{
		Credentials: CredentialsView{
			MGM: CredentialStatus{Supported: true, RetriesRemaining: adapters.UnlimitedRetries},
		},
	}
	buf := bytes.Buffer{}
	(&Formatter{}).renderInfo(&buf, TargetSummary{Reader: "Yubico YubiKey OTP+FIDO+CCID", Adapter: "yubikey"}, result)
	got := buf.String()
	if !strings.Contains(got, "MGM retries remaining: unlimited") {
		t.Fatalf("expected MGM unlimited retries output, got %q", got)
	}
}

func TestYubiKeyCredentialStatusOutput(t *testing.T) {
	const reader = "YubiKey Test"
	for _, tc := range []struct {
		name     string
		read     func(*InfoService, context.Context, StatusRequest) (Response, error)
		ref      byte
		metadata []byte
		text     string
		json     []string
	}{
		{
			name: "PIN factory", read: (*InfoService).PINStatus, ref: 0x80,
			metadata: []byte{5, 1, 1, 6, 2, 3, 2},
			text:     "PIN retries remaining: 2\nPIN default state: factory\n",
			json:     []string{`"retries_remaining":2`, `"default_state":"factory"`},
		},
		{
			name: "PUK changed and blocked", read: (*InfoService).PUKStatus, ref: 0x81,
			metadata: []byte{5, 1, 0, 6, 2, 3, 0},
			text:     "PUK is blocked\nPUK default state: changed\n",
			json:     []string{`"blocked":true`, `"default_state":"changed"`},
		},
		{
			name: "MGM malformed flag", read: (*InfoService).MGMStatus, ref: 0x9B,
			metadata: []byte{5, 1, 2, 1, 1, piv.AlgAES192},
			text:     "MGM retries remaining: unlimited\nMGM default state: unknown (malformed)\nMGM algorithm: aes192 (0x0A)\n",
			json:     []string{`"retries_remaining":-2`, `"default_state":"unknown"`, `"default_reason":"malformed"`, `"algorithm":10`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			stubSelect(card)
			card.SetSuccessResponse(0xF7, tc.metadata)
			service := NewInfoService(newPQCResolver(card, reader))
			response, err := tc.read(service, t.Context(), StatusRequest{Global: GlobalOptions{Reader: reader}})
			if err != nil {
				t.Fatal(err)
			}
			checkCredentialOutput(t, response, tc.text, tc.json)
			if len(card.TransmittedCommands) != 2 || card.TransmittedCommands[0][1] != 0xA4 ||
				!bytes.Equal(card.TransmittedCommands[1], []byte{0, 0xF7, 0, tc.ref}) {
				t.Fatalf("status introduced an unexpected probe: %X", card.TransmittedCommands)
			}
		})
	}
}

func TestInfoCredentialFactoryObservations(t *testing.T) {
	const reader = "YubiKey Test"
	card := emulator.NewCard()
	stubSelect(card)
	for ref, metadata := range map[byte][]byte{
		0x80: {5, 1, 1, 6, 2, 3, 3},
		0x81: {6, 2, 3, 3},
		0x9B: {5, 1, 0, 1, 1, piv.Alg3DES},
	} {
		card.RegisterPrefixHandler([]byte{0, 0xF7, 0, ref}, func(_ *emulator.Card, _ []byte) ([]byte, error) {
			return emulator.BuildSuccessResponse(metadata), nil
		})
	}
	service := NewInfoService(newPQCResolver(card, reader))
	response, err := service.Info(t.Context(), InfoRequest{
		Global: GlobalOptions{Reader: reader}, Sections: []string{"credentials"},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkCredentialOutput(t, response,
		"PIN default state: factory\nPUK retries remaining: 3\nPUK default state: unknown (tag_missing)\nMGM retries remaining: unlimited\nMGM default state: changed\nMGM algorithm: 3des (0x03)\n",
		[]string{
			`"pin":{"supported":true,"retries_remaining":3,"default_state":"factory"}`,
			`"puk":{"supported":true,"retries_remaining":3,"default_state":"unknown","default_reason":"tag_missing"}`,
			`"mgm":{"supported":true,"retries_remaining":-2,"default_state":"changed","algorithm":3}`,
		})

	var instructions []byte
	var references []byte
	for _, cmd := range card.TransmittedCommands {
		instructions = append(instructions, cmd[1])
		if cmd[1] == 0xF7 {
			references = append(references, cmd[3])
		}
	}
	if !bytes.Equal(instructions, []byte{0xA4, 0xF7, 0xF7, 0xF7, 0xCB}) || !bytes.Equal(references, []byte{0x80, 0x81, 0x9B}) {
		t.Fatalf("info introduced an unexpected probe: %X", card.TransmittedCommands)
	}
}

func TestStandardPINStatusOmitsUnobservedDefault(t *testing.T) {
	const reader = "Standard PIV Test"
	card := emulator.NewCard()
	stubSelect(card)
	card.SetResponse(0x20, nil, 0x63C3)
	service := NewInfoService(newPQCResolver(card, reader))
	response, err := service.PINStatus(t.Context(), StatusRequest{Global: GlobalOptions{Reader: reader, Adapter: "standard"}})
	if err != nil {
		t.Fatal(err)
	}
	checkCredentialOutput(t, response, "PIN retries remaining: 3\n", []string{`"result":{"supported":true,"retries_remaining":3}`})
}

func checkCredentialOutput(t *testing.T, response Response, text string, json []string) {
	t.Helper()
	var output bytes.Buffer
	formatter := &Formatter{}
	if err := formatter.WriteResponse(&output, io.Discard, response, GlobalOptions{}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(output.String(), text) {
		t.Fatalf("text = %q, want suffix %q", output.String(), text)
	}
	output.Reset()
	if err := formatter.WriteResponse(&output, io.Discard, response, GlobalOptions{JSON: true}); err != nil {
		t.Fatal(err)
	}
	for _, want := range json {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("JSON = %s, want %s", output.String(), want)
		}
	}
}

// Initialization describes observable profile content, separately from
// private-key certainty. A saved public template counts as profile content;
// a successful but unobservable read without public artifacts does not.
func TestDeriveTokenStateUsesObservablePublicProfileContent(t *testing.T) {
	point := elliptic.Marshal(elliptic.P256(), elliptic.P256().Params().Gx, elliptic.P256().Params().Gy)
	object := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
	objectID, err := piv.ObjectIDForSlot(piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	query := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(objectID))
	for _, adapter := range []adapters.Adapter{yubikey.NewAdapter(), safenet.NewAdapter()} {
		for _, content := range []struct {
			name    string
			present bool
		}{
			{"saved template", true},
			{"no public artifacts", false},
		} {
			t.Run(adapter.Name()+"/"+content.name, func(t *testing.T) {
				card := emulator.NewCard()
				card.SetSuccessResponse(0xA4, nil)
				card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
					command, err := iso7816.ParseCommand(raw)
					if err != nil {
						return nil, err
					}
					if content.present && bytes.Equal(command.Data, query) {
						return emulator.BuildSuccessResponse(object), nil
					}
					return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
				})
				runtime := adapters.NewRuntime(adapters.NewSession(piv.NewClient(card)), adapter)
				slot, err := describeSlot(runtime, piv.SlotAuthentication)
				if err != nil {
					t.Fatal(err)
				}
				if slot.KeyPresent || !slot.KeyUnknown || slot.CertPresent {
					t.Fatalf("passive public profile must not prove private key: %+v", slot)
				}
				wantSource := adapters.PublicKeySource("")
				if content.present {
					wantSource = adapters.PublicKeySourceStoredTemplate
				}
				if slot.PublicKeySource != wantSource {
					t.Fatalf("public source = %q, want %q", slot.PublicKeySource, wantSource)
				}
				state := deriveTokenState(runtime, []SlotView{slot}, adapters.ReportCapabilities(adapter))
				if (state == "initialized") != content.present {
					t.Fatalf("token state = %q for public content present=%v", state, content.present)
				}
			})
		}
	}
}
