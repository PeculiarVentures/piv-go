package app

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"

	"github.com/PeculiarVentures/piv-go/emulator"
)

type mutationTestCardContextFactory struct {
	builders map[string]func() piv.Card
}

type mutationTestCardContext struct {
	builders map[string]func() piv.Card
}

func (f mutationTestCardContextFactory) NewContext() (CardContext, error) {
	return &mutationTestCardContext{builders: f.builders}, nil
}

func (c *mutationTestCardContext) ListReaders() ([]string, error) {
	readers := make([]string, 0, len(c.builders))
	for reader := range c.builders {
		readers = append(readers, reader)
	}
	return readers, nil
}

func (c *mutationTestCardContext) Connect(reader string) (piv.Card, error) {
	return c.builders[reader](), nil
}

func (c *mutationTestCardContext) Release() error { return nil }

func TestShouldPromptPINForSign(t *testing.T) {
	tests := []struct {
		name       string
		policy     string
		explicit   bool
		wantPrompt bool
	}{
		{name: "unknown policy", policy: string(adapters.PINPolicyUnknown), wantPrompt: true},
		{name: "never policy", policy: string(adapters.PINPolicyNever), wantPrompt: false},
		{name: "once policy", policy: string(adapters.PINPolicyOnce), wantPrompt: true},
		{name: "always policy", policy: string(adapters.PINPolicyAlways), wantPrompt: true},
		{name: "explicit pin overrides never", policy: string(adapters.PINPolicyNever), explicit: true, wantPrompt: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			prompt := shouldPromptPINForSign(adapters.SignAuthorization{PINPolicy: adapters.PINPolicy(test.policy)}, test.explicit)
			if prompt != test.wantPrompt {
				t.Fatalf("shouldPromptPINForSign() = %t, want %t", prompt, test.wantPrompt)
			}
		})
	}
}

func TestKeySignSkipsVerifyWhenPolicyAllowsSigningWithoutPIN(t *testing.T) {
	card := newSigningTestCard(t, true, 0x01)
	targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{
		"YubiKey Test": func() piv.Card { return card },
	}}, nil, bytes.NewReader(nil), &bytes.Buffer{})
	service := NewMutationService(targets, nil, bytes.NewReader(nil), &bytes.Buffer{})
	payloadPath := writeSigningPayload(t)

	if _, err := service.KeySign(context.Background(), SignRequest{Global: GlobalOptions{Reader: "YubiKey Test", NonInteractive: true}, Slot: piv.SlotSignature, InputPath: payloadPath, Hash: "sha256", Encoding: "base64", PIN: SecretRequest{Label: "PIN", EnvVar: "PIV_PIN"}}); err != nil {
		t.Fatalf("KeySign() error = %v", err)
	}
	if hasINS(card.TransmittedCommands, 0x20) {
		t.Fatalf("expected sign flow without VERIFY, got commands: % X", card.TransmittedCommands)
	}
}

func TestKeySignUsesVerifyWhenPolicyIsUnknown(t *testing.T) {
	card := newSigningTestCard(t, false, 0x00)
	t.Setenv("PIV_PIN", "123456")
	targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{
		"Standard Token": func() piv.Card { return card },
	}}, nil, bytes.NewReader(nil), &bytes.Buffer{})
	service := NewMutationService(targets, nil, bytes.NewReader(nil), &bytes.Buffer{})
	payloadPath := writeSigningPayload(t)

	if _, err := service.KeySign(context.Background(), SignRequest{Global: GlobalOptions{Reader: "Standard Token", NonInteractive: true}, Slot: piv.SlotSignature, InputPath: payloadPath, Hash: "sha256", Encoding: "base64", PIN: SecretRequest{Label: "PIN", EnvVar: "PIV_PIN"}}); err != nil {
		t.Fatalf("KeySign() error = %v", err)
	}
	if !hasINS(card.TransmittedCommands, 0x20) {
		t.Fatalf("expected VERIFY before signing, got commands: % X", card.TransmittedCommands)
	}
}

func TestKeySignReadsPublicKeyBeforeVerify(t *testing.T) {
	card := newVerifySensitiveSigningCard(t)
	t.Setenv("PIV_PIN", "123456")
	targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{
		"SafeNet Test": func() piv.Card { return card },
	}}, nil, bytes.NewReader(nil), &bytes.Buffer{})
	service := NewMutationService(targets, nil, bytes.NewReader(nil), &bytes.Buffer{})
	payloadPath := writeSigningPayload(t)

	if _, err := service.KeySign(context.Background(), SignRequest{Global: GlobalOptions{Reader: "SafeNet Test", NonInteractive: true}, Slot: piv.SlotSignature, InputPath: payloadPath, Hash: "sha256", Encoding: "base64", PIN: SecretRequest{Label: "PIN", EnvVar: "PIV_PIN"}}); err != nil {
		t.Fatalf("KeySign() error = %v", err)
	}
	assertCommandOrder(t, card.TransmittedCommands, 0xCB, 0x20)
}

func TestKeyChallengeReadsPublicKeyBeforeVerify(t *testing.T) {
	card := newVerifySensitiveSigningCard(t)
	t.Setenv("PIV_PIN", "123456")
	targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{
		"SafeNet Test": func() piv.Card { return card },
	}}, nil, bytes.NewReader(nil), &bytes.Buffer{})
	service := NewMutationService(targets, nil, bytes.NewReader(nil), &bytes.Buffer{})

	if _, err := service.KeyChallenge(context.Background(), ChallengeRequest{Global: GlobalOptions{Reader: "SafeNet Test", NonInteractive: true}, Slot: piv.SlotSignature, ChallengeHex: "813ca5285c28ccee5cab8b10ebda9c908fd6d78ed9dc94cc65ea6cb67a7f13ae", Encoding: "base64", PIN: SecretRequest{Label: "PIN", EnvVar: "PIV_PIN"}, UsePIN: true}); err != nil {
		t.Fatalf("KeyChallenge() error = %v", err)
	}
	assertCommandOrder(t, card.TransmittedCommands, 0xCB, 0x20)
}

func TestFusionRSAPrivateOperationTransaction(t *testing.T) {
	const slot = piv.SlotSignature
	for _, tc := range []struct {
		name       string
		reader     string
		challenge  bool
		pin        bool
		wantScoped bool
		wantCLA    []byte
	}{
		{name: "Fusion sign with PIN", reader: "SafeNet Fusion Test", pin: true, wantScoped: true, wantCLA: []byte{0x10, 0}},
		{name: "Fusion challenge with PIN", reader: "SafeNet Fusion Test", challenge: true, pin: true, wantScoped: true, wantCLA: []byte{0x10, 0}},
		{name: "Fusion challenge without PIN", reader: "SafeNet Fusion Test", challenge: true, wantScoped: true, wantCLA: []byte{0x10, 0}},
		{name: "standard RSA uses normal transport", reader: "Standard Token", pin: true, wantCLA: []byte{0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := newRSAPrivateOperationTestCard()
			var verifyTransaction, authenticateTransaction, pinReads, verifications int
			card.RegisterINSHandler(0x20, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				verifications++
				verifyTransaction = card.begins
				if card.InTransaction != tc.wantScoped || pinReads != 1 {
					t.Errorf("VERIFY transaction active = %t, PIN input reads = %d", card.InTransaction, pinReads)
				}
				return emulator.BuildSuccessResponse(nil), nil
			})
			var frames []byte
			card.RegisterINSHandler(0x87, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				if len(frames) == 0 {
					authenticateTransaction = card.begins
				}
				if card.InTransaction != tc.wantScoped || card.begins != authenticateTransaction || tc.pin && verifyTransaction != authenticateTransaction {
					t.Errorf("authenticate frame left expected transaction %d; current=%d active=%t verify=%d", authenticateTransaction, card.begins, card.InTransaction, verifyTransaction)
				}
				frames = append(frames, raw[0])
				if raw[0] == 0x10 {
					return emulator.BuildSuccessResponse(nil), nil
				}
				return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, []byte{0x42}))), nil
			})
			targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{tc.reader: func() piv.Card { return card }}}, nil, nil, io.Discard)
			input := mutationInput(func() string {
				pinReads++
				if card.InTransaction {
					t.Error("PIN resolved inside card transaction")
				}
				return "123456\n"
			})
			service := NewMutationService(targets, nil, input, io.Discard)
			options := GlobalOptions{Reader: tc.reader, NonInteractive: true}
			pin := SecretRequest{Label: "PIN", ReadFromStdin: true}
			var err error
			if tc.challenge {
				_, err = service.KeyChallenge(t.Context(), ChallengeRequest{
					Global: options, Slot: slot, ChallengeHex: hex.EncodeToString(make([]byte, 384)),
					Encoding: "base64", UsePIN: tc.pin, PIN: pin,
				})
			} else {
				_, err = service.KeySign(t.Context(), SignRequest{
					Global: options, Slot: slot, InputPath: writeSigningPayload(t), Hash: "sha256",
					Encoding: "base64", UsePIN: tc.pin, PIN: pin,
				})
			}
			if err != nil {
				t.Fatal(err)
			}
			wantPINReads := 0
			if tc.pin {
				wantPINReads = 1
			}
			if !slices.Equal(frames, tc.wantCLA) || pinReads != wantPINReads || verifications != wantPINReads || card.InTransaction || card.begins != card.ends {
				t.Fatalf("auth frames %X, PIN reads %d, VERIFY calls %d, Begin/End %d/%d", frames, pinReads, verifications, card.begins, card.ends)
			}
		})
	}
}

func TestFusionRSAPrivateOperationEndFailure(t *testing.T) {
	const reader = "SafeNet Fusion Test"
	endErr := errors.New("test transport detail")
	result := []byte{0x00, 0x42, 0xDD, 0xFF}
	for _, tc := range []struct {
		name       string
		challenge  bool
		json       bool
		file       bool
		failAt     string
		wantPIN    int
		wantVerify int
		wantFrames int
	}{
		{name: "signature file", file: true, wantPIN: 1, wantVerify: 1, wantFrames: 2},
		{name: "challenge raw stdout", challenge: true, wantPIN: 1, wantVerify: 1, wantFrames: 2},
		{name: "signature JSON", json: true, wantPIN: 1, wantVerify: 1, wantFrames: 2},
		{name: "initial selection cleanup", failAt: "initial selection", file: true},
		{name: "private operation select refused", failAt: "select", file: true, wantPIN: 1},
		{name: "private operation verify refused", failAt: "verify", file: true, wantPIN: 1, wantVerify: 1},
		{name: "authentication refused", challenge: true, failAt: "authenticate", file: true, wantPIN: 1, wantVerify: 1, wantFrames: 2},
		{name: "invalid signature response", failAt: "parse", file: true, wantPIN: 1, wantVerify: 1, wantFrames: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := newRSAPrivateOperationTestCard()
			if tc.failAt == "initial selection" {
				card.endErr = endErr
				card.endErrAt = 1
			}
			card.RegisterINSHandler(0xA4, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				if tc.failAt == "select" && card.begins == card.endErrAt {
					return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
				}
				return emulator.BuildSuccessResponse(nil), nil
			})
			var pinReads, verifications, frames int
			card.RegisterINSHandler(0x20, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				verifications++
				if tc.failAt == "verify" {
					return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil
				}
				return emulator.BuildSuccessResponse(nil), nil
			})
			card.RegisterINSHandler(0x87, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				frames++
				if raw[0] == 0x10 || tc.failAt == "parse" {
					return emulator.BuildSuccessResponse(nil), nil
				}
				if tc.failAt == "authenticate" {
					return emulator.BuildResponse(nil, iso7816.SwConditionsNotMet), nil
				}
				return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, result))), nil
			})
			targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{reader: func() piv.Card { return card }}}, nil, nil, io.Discard)
			input := mutationInput(func() string {
				pinReads++
				card.endErr = endErr
				card.endErrAt = card.begins + 1
				return "123456\n"
			})
			service := NewMutationService(targets, nil, input, io.Discard)
			options := GlobalOptions{Reader: reader, NonInteractive: true, JSON: tc.json}
			pin := SecretRequest{Label: "PIN", ReadFromStdin: true}
			var out string
			if tc.file {
				out = filepath.Join(t.TempDir(), "result")
			}
			var response Response
			var err error
			command, kind := "key-sign", "signature"
			if tc.challenge {
				command, kind = "key-challenge", "challenge-response"
				response, err = service.KeyChallenge(t.Context(), ChallengeRequest{
					Global: options, Slot: piv.SlotSignature, ChallengeHex: hex.EncodeToString(make([]byte, 384)),
					Encoding: "raw", Out: out, UsePIN: true, PIN: pin,
				})
			} else {
				response, err = service.KeySign(t.Context(), SignRequest{
					Global: options, Slot: piv.SlotSignature, InputPath: writeSigningPayload(t), Hash: "sha256",
					Encoding: "raw", Out: out, UsePIN: true, PIN: pin,
				})
			}
			if pinReads != tc.wantPIN || verifications != tc.wantVerify || frames != tc.wantFrames {
				t.Fatalf("PIN reads %d, VERIFY calls %d, GENERAL AUTHENTICATE frames %d, error %v", pinReads, verifications, frames, err)
			}
			card.requireClosed(t, card.endErrAt-1)
			if tc.failAt != "" {
				var cleanup *piv.TransactionEndError
				if !errors.Is(err, endErr) || !errors.As(err, &cleanup) || cleanup.CallbackSucceeded != (tc.failAt == "initial selection") {
					t.Fatalf("error = %v, want cleanup error retaining the callback outcome", err)
				}
				if response.Result != nil || len(response.Warnings) != 0 || len(response.rawOutput) != 0 {
					t.Fatalf("failed operation produced response %+v", response)
				}
				if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("output stat error = %v, want nonexistent file", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			artifact, ok := response.Result.(ArtifactResult)
			if !ok || artifact.Kind != kind || artifact.Path != out || response.Command != command {
				t.Fatalf("artifact response = %+v", response)
			}
			var stdout, stderr bytes.Buffer
			if err := (&Formatter{}).WriteResponse(&stdout, &stderr, response, options); err != nil {
				t.Fatal(err)
			}
			const warningCode = "transaction-cleanup-failed"
			const warningText = "Ending the card transaction failed."
			if tc.json {
				var got struct {
					Result   ArtifactResult
					Warnings []Warning
				}
				if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				if got.Result.Encoding != "base64" || got.Result.Data != base64.StdEncoding.EncodeToString(result) ||
					len(got.Warnings) != 2 || got.Warnings[0].Code != "raw-json-coercion" || got.Warnings[1].Code != warningCode || !strings.Contains(got.Warnings[1].Message, warningText) {
					t.Fatalf("JSON output = %s", &stdout)
				}
			} else {
				if len(response.Warnings) != 1 || response.Warnings[0].Code != warningCode || !strings.Contains(stderr.String(), warningText) {
					t.Fatalf("warnings = %+v, stderr = %q", response.Warnings, &stderr)
				}
				if tc.file {
					data, err := os.ReadFile(out)
					if err != nil || !bytes.Equal(data, result) || stdout.Len() != 0 {
						t.Fatalf("file output = %x, error = %v, stdout = %x", data, err, stdout.Bytes())
					}
				} else if !bytes.Equal(stdout.Bytes(), result) {
					t.Fatalf("stdout = %x, want %x", stdout.Bytes(), result)
				}
			}
			if strings.Contains(stdout.String()+stderr.String(), endErr.Error()) {
				t.Fatal("output exposed transport details")
			}
		})
	}
}

func newRSAPrivateOperationTestCard() *certificateTransactionCard {
	card := &certificateTransactionCard{Card: emulator.NewCard(), directAPDUs: true}
	stubSelect(card.Card)
	modulus := iso7816.EncodeTLV(0x81, bytes.Repeat([]byte{0xA7}, 384))
	exponent := iso7816.EncodeTLV(0x82, []byte{0x01, 0x00, 0x01})
	publicKey := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, append(modulus, exponent...)))
	stubCertificateObjects(card.Card, map[uint][]byte{piv.ObjectCertDigitalSig: publicKey})
	return card
}

func newSigningTestCard(t *testing.T, withMetadata bool, pinPolicy byte) *emulator.Card {
	t.Helper()
	point := internalutil.MustEncodeUncompressedPoint(elliptic.P256(), elliptic.P256().Params().Gx, elliptic.P256().Params().Gy)
	publicKeyObject := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
	signatureObject := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}))

	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	card.SetSuccessResponse(0x20, nil)
	card.SetSuccessResponse(0x87, signatureObject)
	stubCertificateObjects(card, map[uint][]byte{piv.ObjectCertDigitalSig: publicKeyObject})
	if withMetadata {
		card.SetSuccessResponse(0xF7, encodeYubiKeySlotMetadata(pinPolicy, point))
	}
	return card
}

func newVerifySensitiveSigningCard(t *testing.T) *emulator.Card {
	t.Helper()
	point := internalutil.MustEncodeUncompressedPoint(elliptic.P256(), elliptic.P256().Params().Gx, elliptic.P256().Params().Gy)
	publicKeyObject := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
	signatureObject := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}))

	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)

	verified := false
	card.RegisterPrefixHandler([]byte{0x00, 0x20, 0x00, 0x80}, func(_ *emulator.Card, _ []byte) ([]byte, error) {
		verified = true
		return emulator.BuildSuccessResponse(nil), nil
	})
	card.RegisterPrefixHandler([]byte{0x00, 0xCB, 0x3F, 0xFF}, func(_ *emulator.Card, _ []byte) ([]byte, error) {
		if verified {
			verified = false
		}
		return emulator.BuildSuccessResponse(publicKeyObject), nil
	})
	card.RegisterINSHandler(0x87, func(_ *emulator.Card, _ []byte) ([]byte, error) {
		if !verified {
			return emulator.BuildResponse(nil, uint16(iso7816.SwSecurityNotSatisfied)), nil
		}
		return emulator.BuildSuccessResponse(signatureObject), nil
	})

	return card
}

func encodeYubiKeySlotMetadata(pinPolicy byte, publicKey []byte) []byte {
	data := iso7816.EncodeTLV(0x01, []byte{piv.AlgECCP256})
	data = append(data, iso7816.EncodeTLV(0x02, []byte{pinPolicy, 0x00})...)
	data = append(data, iso7816.EncodeTLV(0x03, []byte{0x01})...)
	data = append(data, iso7816.EncodeTLV(0x04, iso7816.EncodeTLV(0x86, publicKey))...)
	return data
}

func writeSigningPayload(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(path, []byte("test payload"), 0o644); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	return path
}

func hasINS(commands [][]byte, ins byte) bool {
	for _, command := range commands {
		if len(command) > 1 && command[1] == ins {
			return true
		}
	}
	return false
}

func countINS(commands [][]byte, ins byte) int {
	count := 0
	for _, command := range commands {
		if len(command) > 1 && command[1] == ins {
			count++
		}
	}
	return count
}

func assertCommandOrder(t *testing.T, commands [][]byte, firstINS byte, secondINS byte) {
	t.Helper()
	firstIndex := -1
	secondIndex := -1
	for index, command := range commands {
		if len(command) <= 1 {
			continue
		}
		switch command[1] {
		case firstINS:
			if firstIndex == -1 {
				firstIndex = index
			}
		case secondINS:
			if secondIndex == -1 {
				secondIndex = index
			}
		}
	}
	if firstIndex == -1 || secondIndex == -1 {
		t.Fatalf("expected command sequence with INS %02X before %02X, got: % X", firstINS, secondINS, commands)
	}
	if firstIndex >= secondIndex {
		t.Fatalf("expected INS %02X before %02X, got: % X", firstINS, secondINS, commands)
	}
}

// TestKeyDeleteUnknownSlotStateRefusesNoOp covers the P2 regression where
// KeyDelete returned success Changed=false ("key is already absent") without
// sending MOVE KEY when the slot state was unknown (public object absent,
// unavailable metadata). Unknown must surface as an explicit error.
func TestKeyDeleteUnknownSlotStateAttemptsMoveKey(t *testing.T) {
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	card.SetResponse(0xCB, nil, uint16(iso7816.SwFileNotFound))
	card.SetResponse(0xF7, nil, iso7816.SwInsNotSupported)
	card.SetResponse(0xF6, nil, iso7816.SwClaNotSupported)
	card.EnqueueResponse(0x87, iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, []byte("01234567"))), iso7816.SwSuccess)
	card.EnqueueResponse(0x87, nil, iso7816.SwSuccess)
	targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{
		"YubiKey Test": func() piv.Card { return card },
	}}, nil, bytes.NewReader(nil), &bytes.Buffer{})
	service := NewMutationService(targets, NewOperationPlanner(bytes.NewReader(nil), &bytes.Buffer{}), bytes.NewReader(nil), &bytes.Buffer{})
	t.Setenv("UNKNOWN_DELETE_MGM", "010203040506070801020304050607080102030405060708")
	_, err := service.KeyDelete(context.Background(), DeleteRequest{
		Global: GlobalOptions{Reader: "YubiKey Test", Adapter: "yubikey", NonInteractive: true},
		Slot:   piv.SlotSignature, Yes: true,
	}, SecretRequest{Label: "management key", EnvVar: "UNKNOWN_DELETE_MGM"})
	if err == nil {
		t.Fatalf("KeyDelete on unknown slot state must fail, got success")
	}
	if !hasINS(card.TransmittedCommands, 0xF6) || hasINS(card.TransmittedCommands, 0x47) {
		t.Fatalf("deletion must try MOVE KEY with no replacement by default: %v, APDUs=%X", err, card.TransmittedCommands)
	}
	mapped := (&ErrorMapper{}).Map(err)
	if mapped == nil || mapped.Code != "unsupported-capability" || mapped.ExitCode != 4 {
		t.Fatalf("unsupported MOVE KEY must map to unsupported-capability exit 4, got %+v", mapped)
	}
}
