package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

type mutationInput func() string

func (input mutationInput) Read(p []byte) (int, error) {
	return copy(p, input()), io.EOF
}

func TestCertImportRechecksSlotAfterManagementKeyInput(t *testing.T) {
	const managementKey = "01020304050607080102030405060708"
	card, service, options := newCertificateMutationTestService(t, "YubiKey Test")
	der := mustTestCertificate(t)
	stubCertificateObjects(card.Card, nil)
	stubMatchingCertificateMetadata(t, card.Card, der)
	service.input = mutationInput(func() string {
		requireCompletedPreflight(t, card)
		card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
		return managementKey + "\n"
	})
	_, err := service.CertImport(context.Background(), CertImportRequest{
		Global: options, Slot: piv.SlotSignature, Path: writeCertificateTestInput(t, der),
		ManagementKey: SecretRequest{Label: "management key", ReadFromStdin: true},
	})
	if !errors.Is(err, piv.ErrPublicKeyNotFound) {
		t.Fatalf("revalidation error = %v, want native key absence", err)
	}
	if hasAPDU(card.Card, 0x87) || hasAPDU(card.Card, 0xDB) {
		t.Fatal("certificate import authenticated or wrote using stale evidence")
	}
	requireYubiKeyCertificateInspection(t, card.Card, 2)
	card.requireClosed(t, 2)
}

func TestCertDeleteRechecksSlotAfterConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		status       uint16
		cancel       bool
		transactions int
		wantErr      error
	}{
		{name: "certificate disappeared", status: iso7816.SwFileNotFound, transactions: 2},
		{name: "object became inaccessible", status: iso7816.SwSecurityNotSatisfied, transactions: 2, wantErr: iso7816.StatusError(iso7816.SwSecurityNotSatisfied)},
		{name: "context canceled during confirmation", cancel: true, transactions: 1, wantErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			card, service, options := newCertificateMutationTestService(t, "Standard Token")
			options.NonInteractive = false
			der := mustTestCertificate(t)
			registerNativeCertificateInspector(t, service, der)
			card.SetSuccessResponse(0xCB, certificateTestObject(der))
			service.planner = NewOperationPlanner(mutationInput(func() string {
				requireCompletedPreflight(t, card)
				if tc.cancel {
					cancel()
				} else {
					card.SetResponse(0xCB, nil, tc.status)
				}
				return "yes\n"
			}), io.Discard)
			response, err := service.CertDelete(ctx, DeleteRequest{Global: options, Slot: piv.SlotSignature})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CertDelete error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && response.Result.(MutationResult).Changed {
				t.Fatal("certificate was already absent after confirmation")
			}
			if hasAPDU(card.Card, 0xDB) {
				t.Fatal("certificate clear used stale evidence")
			}
			card.requireClosed(t, tc.transactions)
		})
	}
}

func TestCertImportClosesCardOnTransactionFailure(t *testing.T) {
	failure := errors.New("test transaction failure")
	for _, failsOnBegin := range []bool{true, false} {
		name := "end"
		if failsOnBegin {
			name = "begin"
		}
		t.Run(name, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "Standard Token")
			card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
			wantEnds := 1
			if failsOnBegin {
				card.beginErr = failure
				wantEnds = 0
			} else {
				card.endErr = failure
			}
			path := writeCertificateTestInput(t, mustTestCertificate(t))
			_, err := service.CertImport(context.Background(), CertImportRequest{Global: options, Slot: piv.SlotSignature, Path: path})
			if !errors.Is(err, failure) || !card.Closed || card.InTransaction || card.begins != 1 || card.ends != wantEnds {
				t.Fatalf("transaction error=%v begins=%d ends=%d active=%t card closed=%t", err, card.begins, card.ends, card.InTransaction, card.Closed)
			}
			if hasAPDU(card.Card, 0xDB) || hasAPDU(card.Card, 0x87) {
				t.Fatal("operation continued after failed preflight transaction")
			}
		})
	}
}

func TestSlotMutationReportsConfirmedWriteWhenFinalTransactionEndFails(t *testing.T) {
	for _, tc := range []struct {
		action       string
		reader       string
		operation    string
		transactions int
		writeINS     byte
	}{
		{"key-generate", "YubiKey Test", "key generation", 1, 0x47},
		{"cert-import", "YubiKey Test", "certificate import", 2, 0xDB},
		{"cert-delete", "Standard Token", "certificate deletion", 2, 0xDB},
		{"key-delete", "YubiKey Test", "key deletion", 2, 0xF6},
		{"setup-reset-slot", "SafeNet Fusion Test", "slot reset", 1, 0xDB},
	} {
		t.Run(tc.action, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, tc.reader)
			underlying := errors.New("lost cleanup response")
			card.endErr = &pcsc.Error{Op: "end transaction", Err: underlying}
			card.endErrAt = tc.transactions + 1
			card.SetSuccessResponse(0xDB, nil)
			enqueueManagementAuthPair(card.Card, 1)
			const env = "PIV_TEST_FINAL_END_FAILURE_MANAGEMENT_KEY"
			t.Setenv(env, "01020304050607080102030405060708")
			credential := SecretRequest{EnvVar: env}
			ctx := context.Background()
			var response Response
			var err error
			switch tc.action {
			case "key-generate":
				stubCertificateObjects(card.Card, nil)
				generator := &ecdsa.PublicKey{Curve: elliptic.P256(), X: elliptic.P256().Params().Gx, Y: elliptic.P256().Params().Gy}
				point, pointErr := generator.Bytes()
				if pointErr != nil {
					t.Fatal(pointErr)
				}
				card.SetSuccessResponse(0x47, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
				response, err = service.KeyGenerate(ctx, KeyGenerateRequest{Global: options, Slot: piv.SlotSignature, Algorithm: piv.AlgECCP256, AlgorithmName: "p256", ManagementKey: credential})
			case "cert-import":
				der := mustTestCertificate(t)
				stubCertificateObjects(card.Card, nil)
				stubMatchingCertificateMetadata(t, card.Card, der)
				response, err = service.CertImport(ctx, CertImportRequest{Global: options, Slot: piv.SlotSignature, Path: writeCertificateTestInput(t, der), ManagementKey: credential})
			case "cert-delete":
				der := mustTestCertificate(t)
				registerNativeCertificateInspector(t, service, der)
				card.SetSuccessResponse(0xCB, certificateTestObject(der))
				response, err = service.CertDelete(ctx, DeleteRequest{Global: options, Slot: piv.SlotSignature, Yes: true})
			case "key-delete":
				der := mustTestCertificate(t)
				stubCertificateObjects(card.Card, map[uint][]byte{piv.ObjectCertDigitalSig: certificateTestObject(der)})
				stubMatchingCertificateMetadata(t, card.Card, der)
				card.SetSuccessResponse(0x03, []byte{5, 7, 1, 0, 0, 0})
				card.SetSuccessResponse(0xF6, nil)
				response, err = service.KeyDelete(ctx, DeleteRequest{Global: options, Slot: piv.SlotSignature, Yes: true}, credential)
			case "setup-reset-slot":
				stubSafeNetResetSlot(t, card)
				response, err = service.SetupResetSlot(ctx, SetupResetSlotRequest{Global: options, Slot: piv.SlotSignature, Yes: true, ManagementKey: credential})
				if countINS(card.TransmittedCommands, 0x87) != 2 || countINS(card.TransmittedCommands, 0xDB) != 3 {
					t.Fatal("SafeNet reset must use one management authentication exchange and finish all three writes")
				}
			}
			var confirmed *ConfirmedMutationError
			var cleanup *piv.TransactionEndError
			if !errors.As(err, &confirmed) || confirmed.Action != tc.operation || confirmed.Slot != piv.SlotSignature ||
				!errors.As(err, &cleanup) || !cleanup.CallbackSucceeded || !errors.Is(err, underlying) {
				t.Fatalf("cleanup error = %v, want confirmed %s with underlying cause", err, tc.operation)
			}
			result, ok := response.Result.(MutationResult)
			if !ok || !result.Changed || !hasAPDU(card.Card, tc.writeINS) {
				t.Fatalf("confirmed write result = %+v", response.Result)
			}
			mapped := (&ErrorMapper{}).Map(err)
			if mapped.Code != "partial-failure" || !strings.Contains(mapped.Message, "completed before") || !errors.Is(mapped, underlying) {
				t.Fatalf("mapped confirmed mutation error = %+v", mapped)
			}
			card.requireClosed(t, tc.transactions)
		})
	}
}

func TestSetupResetSlotReturnsPartialMutationWithoutClaimingSuccess(t *testing.T) {
	card, service, options := newCertificateMutationTestService(t, "SafeNet Fusion Test")
	stubSafeNetResetSlot(t, card)
	enqueueManagementAuthPair(card.Card, 1)
	card.EnqueueResponse(0xDB, nil, iso7816.SwSuccess)
	card.EnqueueResponse(0xDB, nil, iso7816.SwSecurityNotSatisfied)
	service.input = strings.NewReader("01020304050607080102030405060708\n")
	response, err := service.SetupResetSlot(context.Background(), SetupResetSlotRequest{
		Global: options, Slot: piv.SlotSignature, Yes: true,
		ManagementKey: SecretRequest{Label: "management key", ReadFromStdin: true},
	})
	var partial *adapters.SlotMutationError
	var confirmed *ConfirmedMutationError
	if !errors.As(err, &partial) || errors.As(err, &confirmed) || partial.Stage != "clear private key" || partial.PrivateKeyMayHaveChanged ||
		!iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) || response.Result != nil {
		t.Fatalf("slot reset result=%+v error=%v, want typed partial private-key clear failure", response.Result, err)
	}
	mapped := (&ErrorMapper{}).Map(err)
	if mapped.Code != "partial-failure" || !errors.Is(mapped, partial) {
		t.Fatalf("mapped slot reset error = %+v", mapped)
	}
	card.requireClosed(t, 1)
}

func stubSafeNetResetSlot(t *testing.T, card *certificateTransactionCard) {
	t.Helper()
	card.directAPDUs = true
	card.RegisterPrefixHandler([]byte{0x81, 0xCB, 0xDF, 0x30}, func(_ *emulator.Card, _ []byte) ([]byte, error) {
		return emulator.BuildSuccessResponse(nil), nil
	})
	card.RegisterPrefixHandler([]byte{0x81, 0xCB, 0x3F, 0xFF, 0x05, 0x4D, 0x03, 0xFF, 0x90, 0x0C}, func(_ *emulator.Card, _ []byte) ([]byte, error) {
		metadata := iso7816.EncodeTLV(0xE2, []byte{0x83, 1, byte(piv.SlotSignature), 0x8A, 1, 3})
		metadata = append(metadata, 0x80, 1, 0xFF, 0x9D, 1, 0)
		return emulator.BuildSuccessResponse(metadata), nil
	})
	objects := map[uint][]byte{
		0xFFF30A: certificateTestObject(mustTestCertificate(t)),
	}
	stubCertificateObjects(card.Card, objects)
	card.RegisterINSHandler(0xDB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		command, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		if bytes.HasPrefix(command.Data, certificateObjectQuery(0xFFF30A)) {
			delete(objects, 0xFFF30A)
		}
		return nil, emulator.ErrUnhandled
	})
}

func TestSuccessfulReadOnlyCallbackEndFailureDoesNotClaimMutation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		transactions int
	}{
		{"initial SELECT", 0},
		{"matching certificate preflight", 1},
		{"certificate disappeared before final delete", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "Standard Token")
			card.endErr = &pcsc.Error{Op: "end transaction", Err: errors.New("test cleanup failure")}
			card.endErrAt = 1 + tc.transactions
			der := mustTestCertificate(t)
			card.SetSuccessResponse(0xCB, certificateTestObject(der))
			var response Response
			var err error
			if tc.transactions < 2 {
				card.SetSuccessResponse(0xCB, testMixedCertificateObject(t, der))
				response, err = service.CertImport(context.Background(), CertImportRequest{Global: options, Slot: piv.SlotSignature, Path: writeCertificateTestInput(t, der)})
			} else {
				registerNativeCertificateInspector(t, service, der)
				options.NonInteractive = false
				service.planner = NewOperationPlanner(mutationInput(func() string {
					requireCompletedPreflight(t, card)
					card.SetResponse(0xCB, nil, iso7816.SwFileNotFound)
					return "yes\n"
				}), io.Discard)
				response, err = service.CertDelete(context.Background(), DeleteRequest{Global: options, Slot: piv.SlotSignature})
			}
			var confirmed *ConfirmedMutationError
			var cleanup *piv.TransactionEndError
			if errors.As(err, &confirmed) || !errors.As(err, &cleanup) || !cleanup.CallbackSucceeded || !errors.Is(err, card.endErr) {
				t.Fatalf("read-only cleanup error = %v", err)
			}
			if got := (&ErrorMapper{}).Map(err); got.Code != "transport-failure" || response.Result != nil || hasAPDU(card.Card, 0xDB) {
				t.Fatalf("read-only cleanup mapping=%+v result=%+v", got, response.Result)
			}
			card.requireClosed(t, tc.transactions)
		})
	}
}

func TestKeyDeleteClearsRemnantsAfterNativeDeletion(t *testing.T) {
	for _, recheck := range []bool{false, true} {
		name := "before confirmation"
		if recheck {
			name = "after confirmation"
		}
		t.Run(name, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "YubiKey Test")
			der := mustTestCertificate(t)
			stubCertificateObjects(card.Card, map[uint][]byte{piv.ObjectCertDigitalSig: certificateTestObject(der)})
			const envVar = "PIV_TEST_DELETE_TRANSACTION_MANAGEMENT_KEY"
			t.Setenv(envVar, "01020304050607080102030405060708")
			if recheck {
				stubMatchingCertificateMetadata(t, card.Card, der)
				options.NonInteractive = false
				service.planner = NewOperationPlanner(mutationInput(func() string {
					requireCompletedPreflight(t, card)
					card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
					return "yes\n"
				}), io.Discard)
			} else {
				card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
			}
			enqueueManagementAuthPair(card.Card, 1)
			card.SetSuccessResponse(0xDB, nil)
			response, err := service.KeyDelete(context.Background(), DeleteRequest{
				Global: options, Slot: piv.SlotSignature, Yes: !recheck,
			}, SecretRequest{EnvVar: envVar})
			if err != nil || !response.Result.(MutationResult).Changed {
				t.Fatalf("KeyDelete = %+v, %v", response.Result, err)
			}
			if hasAPDU(card.Card, 0xF6) || countINS(card.TransmittedCommands, 0xDB) != 1 || countINS(card.TransmittedCommands, 0x87) != 2 {
				t.Fatal("recovery must authenticate and clear the certificate without MOVE KEY")
			}
			requireYubiKeyCertificateInspection(t, card.Card, 2)
			card.requireClosed(t, 2)
		})
	}
}

func TestKeyDeleteReusesFinalLockedInspection(t *testing.T) {
	card, service, options := newCertificateMutationTestService(t, "YubiKey Test")
	der := mustTestCertificate(t)
	stubCertificateObjects(card.Card, map[uint][]byte{piv.ObjectCertDigitalSig: certificateTestObject(der)})
	stubMatchingCertificateMetadata(t, card.Card, der)
	card.SetSuccessResponse(0x03, []byte{5, 7, 1, 0, 0, 0})
	card.SetSuccessResponse(0xF6, nil)
	card.SetSuccessResponse(0xDB, nil)
	enqueueManagementAuthPair(card.Card, 1)
	const envVar = "PIV_TEST_DELETE_TRANSACTION_MANAGEMENT_KEY"
	t.Setenv(envVar, "01020304050607080102030405060708")
	response, err := service.KeyDelete(context.Background(), DeleteRequest{Global: options, Slot: piv.SlotSignature, Yes: true}, SecretRequest{EnvVar: envVar})
	if err != nil || !response.Result.(MutationResult).Changed {
		t.Fatalf("KeyDelete = %+v, %v", response.Result, err)
	}
	if !hasAPDU(card.Card, 0xF6) || !hasAPDU(card.Card, 0xDB) {
		t.Fatal("expected both private deletion and public object clear")
	}
	if countINS(card.TransmittedCommands, 0x87) != 2 {
		t.Fatal("key deletion must use one management authentication exchange")
	}
	requireYubiKeyCertificateInspection(t, card.Card, 2)
	card.requireClosed(t, 2)
}

func TestKeyReplacementLocksOnlyAfterManagementKeyInput(t *testing.T) {
	for _, action := range []string{"generate", "import"} {
		t.Run(action, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "YubiKey Test")
			stubCertificateObjects(card.Card, nil)
			card.SetSuccessResponse(0xDB, nil)
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			point, err := key.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			card.SetSuccessResponse(0x47, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
			card.SetSuccessResponse(0xFE, nil)
			card.RegisterPrefixHandler([]byte{0x00, 0xF7, 0x00, byte(piv.SlotManagement)}, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				return emulator.BuildSuccessResponse(iso7816.EncodeTLV(0x01, []byte{piv.AlgAES192})), nil
			})
			enqueueManagementAuthPair(card.Card, 1)
			service.input = mutationInput(func() string {
				if card.InTransaction || card.begins != 1 || card.ends != 1 {
					t.Error("management credential read while a key transaction was active")
				}
				return "010203040506070801020304050607080102030405060708\n"
			})
			credential := SecretRequest{Label: "management key", ReadFromStdin: true}
			wantINS := byte(0x47)
			if action == "generate" {
				_, err = service.KeyGenerate(context.Background(), KeyGenerateRequest{Global: options, Slot: piv.SlotSignature, Algorithm: piv.AlgECCP256, AlgorithmName: "p256", ManagementKey: credential})
			} else {
				wantINS = 0xFE
				privateDER, marshalErr := x509.MarshalECPrivateKey(key)
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				path := writeCertificateTestInput(t, privateDER)
				_, err = service.KeyImport(context.Background(), KeyImportRequest{Global: options, Slot: piv.SlotSignature, Algorithm: piv.AlgECCP256, AlgorithmName: "p256", Path: path, ManagementKey: credential})
			}
			if err != nil {
				t.Fatal(err)
			}
			if !hasAPDU(card.Card, wantINS) || !hasAPDU(card.Card, 0xDB) {
				t.Fatal("expected both the private command and public object writes")
			}
			if countINS(card.TransmittedCommands, 0x87) != 2 {
				t.Fatal("key replacement must use one management authentication exchange")
			}
			var managementReads int
			for _, raw := range card.TransmittedCommands {
				if raw[1] == 0xF7 && raw[3] == byte(piv.SlotManagement) {
					managementReads++
				}
				if raw[1] == 0x87 && raw[2] != piv.AlgAES192 {
					t.Fatalf("management authentication used algorithm %02X, want AES-192", raw[2])
				}
			}
			if managementReads != 1 {
				t.Fatalf("management algorithm reads = %d, want 1", managementReads)
			}
			card.requireClosed(t, 1)
		})
	}
}

func TestKeyGenerationDryRunSkipsAmbiguousManagementAlgorithmLookup(t *testing.T) {
	card, service, options := newCertificateMutationTestService(t, "YubiKey Test")
	service.input = strings.NewReader("010203040506070801020304050607080102030405060708\n")
	response, err := service.KeyGenerate(context.Background(), KeyGenerateRequest{
		Global: options, Slot: piv.SlotSignature, Algorithm: piv.AlgECCP256, AlgorithmName: "p256", DryRun: true,
		ManagementKey: SecretRequest{Label: "management key", ReadFromStdin: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	result := response.Result.(MutationResult)
	if !result.DryRun || result.Changed || len(result.Plan.Credentials) != 1 || !strings.Contains(result.Plan.Credentials[0], "24 bytes") {
		t.Fatalf("unexpected generation plan: %+v", result)
	}
	if hasAPDU(card.Card, 0xF7) || hasAPDU(card.Card, 0x87) || hasAPDU(card.Card, 0x47) {
		t.Fatal("dry-run queried the management algorithm, authenticated, or generated a key")
	}
	card.requireClosed(t, 0)
}

func TestKeyGenerationPreservesManagementAlgorithmReadError(t *testing.T) {
	disconnected := &pcsc.Error{Op: "transmit", Err: errors.New("test management metadata connection lost")}
	for _, tc := range []struct {
		name      string
		metadata  []byte
		transport error
		want      error
		code      string
	}{
		{name: "transport", transport: disconnected, want: disconnected, code: "transport-failure"},
		{name: "malformed", metadata: iso7816.EncodeTLV(0x01, nil), want: piv.ErrMalformedPublicObject, code: "invalid-public-object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "YubiKey Test")
			stubCertificateObjects(card.Card, nil)
			service.input = strings.NewReader("010203040506070801020304050607080102030405060708\n")
			card.RegisterPrefixHandler([]byte{0x00, 0xF7, 0x00, byte(piv.SlotManagement)}, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				return emulator.BuildSuccessResponse(tc.metadata), tc.transport
			})
			_, err := service.KeyGenerate(context.Background(), KeyGenerateRequest{
				Global: options, Slot: piv.SlotSignature, Algorithm: piv.AlgECCP256, AlgorithmName: "p256",
				ManagementKey: SecretRequest{Label: "management key", ReadFromStdin: true},
			})
			mapped := (&ErrorMapper{}).Map(err)
			if !errors.Is(err, tc.want) || mapped == nil || mapped.Code != tc.code {
				t.Fatalf("key generation error = %v, mapped %v, want %v (%s)", err, mapped, tc.want, tc.code)
			}
			if hasAPDU(card.Card, 0x87) || hasAPDU(card.Card, 0x47) || hasAPDU(card.Card, 0xDB) {
				t.Fatal("failed algorithm discovery reached authentication or mutation")
			}
			card.requireClosed(t, 1)
		})
	}
}

func requireCompletedPreflight(t *testing.T, card *certificateTransactionCard) {
	t.Helper()
	if card.InTransaction || card.begins != 2 || card.ends != 2 {
		t.Error("interactive input started before the preflight transaction released the card")
	}
}
