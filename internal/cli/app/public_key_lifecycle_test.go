package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestPublicKeyLifecycleErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
		exit int
	}{
		{piv.ErrPublicKeyConflict, "public-key-conflict", 6},
		{piv.ErrPublicKeyNotFound, "not-found", 5},
		{piv.ErrMalformedPublicObject, "invalid-public-object", 7},
		{&adapters.SlotMutationError{Slot: piv.SlotSignature, Operation: "import key", Stage: "persist public key", PrivateKeyMayHaveChanged: true, Err: iso7816.StatusError(iso7816.SwSecurityNotSatisfied)}, "partial-failure", 7},
	} {
		got := (&ErrorMapper{}).Map(tc.err)
		if got.Code != tc.code || got.ExitCode != tc.exit || !errors.Is(got, tc.err) {
			t.Fatalf("error mapping: %+v", got)
		}
	}
}

func TestCertificateRecoveredKeyConflictHint(t *testing.T) {
	mapper := &ErrorMapper{}
	recovered := mapper.Map(adapters.ErrCertificateRecoveredKeyConflict)
	if recovered.Code != "public-key-conflict" || recovered.ExitCode != 6 ||
		!strings.Contains(recovered.Hint, "restore consistent public key evidence") {
		t.Fatalf("unexpected recovery hint: %+v", recovered)
	}
	if generic := mapper.Map(piv.ErrPublicKeyConflict); strings.Contains(generic.Hint, "restore") {
		t.Fatalf("generic conflict suggests reimport: %+v", generic)
	}
}

func TestCertificateMutationsPropagateInspectionErrors(t *testing.T) {
	disconnected := errors.New("disconnected test card")
	for _, tc := range []struct {
		name      string
		data      []byte
		status    uint16
		transport error
		want      error
	}{
		{name: "access denied", status: iso7816.SwSecurityNotSatisfied, want: iso7816.StatusError(iso7816.SwSecurityNotSatisfied)},
		{name: "transport failure", transport: disconnected, want: disconnected},
		{name: "malformed object", data: []byte{0x53, 0x01, 0x70}, status: iso7816.SwSuccess, want: piv.ErrMalformedPublicObject},
		{name: "empty certificate payload", data: certificateTestObject(nil), status: iso7816.SwSuccess, want: piv.ErrMalformedPublicObject},
		{name: "bad GZIP", data: certificateTestObjectWithInfo([]byte{1, 2, 3}, 1), status: iso7816.SwSuccess, want: piv.ErrMalformedPublicObject},
	} {
		for _, action := range []string{"import", "delete"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				card, service, options := newCertificateMutationTestService(t, "Standard Token")
				if tc.transport != nil {
					card.RegisterINSHandler(0xCB, func(*emulator.Card, []byte) ([]byte, error) {
						return nil, tc.transport
					})
				} else {
					card.SetResponse(0xCB, tc.data, tc.status)
				}
				var err error
				if action == "import" {
					path := writeCertificateTestInput(t, mustTestCertificate(t))
					_, err = service.CertImport(context.Background(), CertImportRequest{Global: options, Slot: piv.SlotSignature, Path: path, Raw: true})
				} else {
					_, err = service.CertDelete(context.Background(), DeleteRequest{Global: options, Slot: piv.SlotSignature, Yes: true})
				}
				if !errors.Is(err, tc.want) {
					t.Fatalf("error = %v, want %v", err, tc.want)
				}
				if action == "import" {
					wantType := adapters.ErrCertificateKeyRead
					if errors.Is(tc.want, piv.ErrMalformedPublicObject) {
						wantType = adapters.ErrCertificateKeyInconsistent
					}
					if !errors.Is(err, wantType) {
						t.Fatalf("import error = %v, want classification %v", err, wantType)
					}
				}
				if hasAPDU(card.Card, 0xDB) || hasAPDU(card.Card, 0x87) {
					t.Fatal("failed inspection reached certificate authentication or writing")
				}
				requireCertificateObjectReads(t, card.Card, 1, piv.ObjectCertDigitalSig)
				card.requireClosed(t, 1)
			})
		}
	}
}

func TestCertDeleteRevalidatesIndependentKeyForDamagedCertificate(t *testing.T) {
	const env = "PIV_TEST_DAMAGED_CERT_MANAGEMENT_KEY"
	t.Setenv(env, "01020304050607080102030405060708")
	for _, tc := range []struct {
		name       string
		dryRun     bool
		keyRemoved bool
	}{
		{name: "dry run", dryRun: true},
		{name: "clear certificate only"},
		{name: "key disappears during confirmation", keyRemoved: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "YubiKey Test")
			stubCertificateObjects(card.Card, map[uint][]byte{piv.ObjectCertDigitalSig: certificateTestObject([]byte{0x30, 0x00})})
			stubMatchingCertificateMetadata(t, card.Card, mustTestCertificate(t))
			enqueueManagementAuthPair(card.Card, 1)
			card.SetSuccessResponse(0xDB, nil)
			if tc.keyRemoved {
				options.NonInteractive = false
				service.planner = NewOperationPlanner(mutationInput(func() string {
					requireCompletedPreflight(t, card)
					card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
					return "yes\n"
				}), io.Discard)
			}
			response, err := service.CertDelete(context.Background(), DeleteRequest{
				Global: options, Slot: piv.SlotSignature, Yes: !tc.keyRemoved, DryRun: tc.dryRun, ManagementKey: SecretRequest{EnvVar: env},
			})
			changed := !tc.dryRun && !tc.keyRemoved
			if tc.keyRemoved {
				if !errors.Is(err, piv.ErrMalformedPublicObject) {
					t.Fatalf("deletion without independent key = %v", err)
				}
			} else if result, ok := response.Result.(MutationResult); err != nil || !ok || result.Changed != changed || result.DryRun != tc.dryRun {
				t.Fatalf("CertDelete = %+v, %v", response.Result, err)
			}
			reads, writes, auth := 2, 0, 0
			if tc.dryRun {
				reads = 1
			}
			if changed {
				writes, auth = 1, 2
			}
			if countINS(card.TransmittedCommands, 0xDB) != writes || countINS(card.TransmittedCommands, 0x87) != auth || hasAPDU(card.Card, 0xF6) {
				t.Fatal("unexpected APDUs while deleting damaged certificate")
			}
			requireYubiKeyCertificateInspection(t, card.Card, reads)
			card.requireClosed(t, reads)
		})
	}
}

func TestCertImportChecksNativeKeyBeforeUnchangedResult(t *testing.T) {
	cert := mustTestCertificate(t)
	path := writeCertificateTestInput(t, cert)
	certKey, err := piv.CertificatePublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	otherKey := &ecdsa.PublicKey{Curve: elliptic.P256(), X: elliptic.P256().Params().Gx, Y: elliptic.P256().Params().Gy}
	for _, tc := range []struct {
		name        string
		key         *ecdsa.PublicKey
		raw         bool
		emptyObject bool
		want        error
	}{
		{name: "matching native key", key: certKey.(*ecdsa.PublicKey)},
		{name: "matching native key in raw mode", key: certKey.(*ecdsa.PublicKey), raw: true},
		{name: "conflicting native key", key: otherKey, want: piv.ErrPublicKeyConflict},
		{name: "native slot empty", want: piv.ErrPublicKeyConflict},
		{name: "native slot and certificate object empty", emptyObject: true, want: piv.ErrPublicKeyNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "YubiKey Test")
			if tc.emptyObject {
				stubCertificateObjects(card.Card, nil)
			} else {
				stubCertificateObjects(card.Card, map[uint][]byte{piv.ObjectCertDigitalSig: certificateTestObject(cert)})
			}
			if tc.key == nil {
				card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
			} else {
				point, err := tc.key.Bytes()
				if err != nil {
					t.Fatal(err)
				}
				card.SetSuccessResponse(0xF7, encodeYubiKeySlotMetadata(0x02, point))
			}
			response, err := service.CertImport(context.Background(), CertImportRequest{Global: options, Slot: piv.SlotSignature, Path: path, Raw: tc.raw})
			if !errors.Is(err, tc.want) {
				t.Fatalf("CertImport error = %v, want %v", err, tc.want)
			}
			if tc.emptyObject {
				mapped := (&ErrorMapper{}).Map(err)
				if mapped.Code != "not-found" || mapped.ExitCode != 5 {
					t.Fatalf("empty slot mapped to %+v", mapped)
				}
			}
			if tc.want == nil && response.Result.(MutationResult).Changed {
				t.Fatal("same standard certificate should be unchanged")
			}
			if hasAPDU(card.Card, 0xDB) || hasAPDU(card.Card, 0x87) {
				t.Fatal("rejected or matching certificate reached authentication or writing")
			}
			requireYubiKeyCertificateInspection(t, card.Card, 1)
			card.requireClosed(t, 1)
		})
	}
}

func TestCertImportEndsTransactionWhenPIVSelectFails(t *testing.T) {
	card, service, options := newCertificateMutationTestService(t, "Standard Token")
	card.EnqueueResponse(0xA4, nil, iso7816.SwSuccess)
	card.EnqueueResponse(0xA4, nil, iso7816.SwFileNotFound)
	path := writeCertificateTestInput(t, mustTestCertificate(t))
	if _, err := service.CertImport(context.Background(), CertImportRequest{Global: options, Slot: piv.SlotSignature, Path: path}); err == nil {
		t.Fatal("certificate import succeeded after PIV SELECT failed")
	}
	if len(card.TransmittedCommands) != 2 || card.TransmittedCommands[0][1] != 0xA4 || card.TransmittedCommands[1][1] != 0xA4 {
		t.Fatalf("unexpected commands after SELECT failure: %X", card.TransmittedCommands)
	}
	card.requireClosed(t, 1)
}

func requireYubiKeyCertificateInspection(t *testing.T, card *emulator.Card, wantReads int) {
	t.Helper()
	standalone, err := yubikey.PublicKeyObjectID(piv.SlotSignature)
	if err != nil {
		t.Fatal(err)
	}
	requireCertificateObjectReads(t, card, wantReads, piv.ObjectCertDigitalSig, standalone)
	metadataReads := 0
	for _, raw := range card.TransmittedCommands {
		if len(raw) >= 4 && raw[1] == 0xF7 && raw[3] == byte(piv.SlotSignature) {
			metadataReads++
		}
	}
	if metadataReads != wantReads {
		t.Fatalf("slot metadata reads = %d, want %d", metadataReads, wantReads)
	}
}

func TestCertMutationsReuseSafeNetInspection(t *testing.T) {
	const mirror = 0xFFF30A
	der := mustTestCertificate(t)
	certObject := certificateTestObject(der)
	path := writeCertificateTestInput(t, der)
	const env = "PIV_TEST_CERT_MANAGEMENT_KEY"
	t.Setenv(env, "01020304050607080102030405060708")
	key := SecretRequest{EnvVar: env}
	for _, tc := range []struct {
		name    string
		source  uint
		action  string
		dryRun  bool
		confirm bool
		changed bool
		refused bool
	}{
		{name: "standard match", source: piv.ObjectCertDigitalSig, action: "import"},
		{name: "same mirror migrates", source: mirror, action: "import", changed: true},
		{name: "delete mirror certificate", source: mirror, action: "delete", confirm: true, changed: true},
		{name: "authoritative absence", action: "delete", confirm: true},
		{name: "delete dry run", source: mirror, action: "delete", dryRun: true},
		{name: "delete declined", source: mirror, action: "delete", refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "SafeNet Fusion Test")
			objects := map[uint][]byte{tc.source: certObject}
			if tc.action == "import" {
				objects[mirror] = testCertificateTemplate(t, der)
				if tc.source == mirror {
					objects[mirror] = testMixedCertificateObject(t, der)
				}
			}
			stubCertificateObjects(card.Card, objects)
			enqueueManagementAuthPair(card.Card, 1)
			card.SetSuccessResponse(0xDB, nil)
			var response Response
			var err error
			if tc.action == "import" {
				response, err = service.CertImport(context.Background(), CertImportRequest{Global: options, Slot: piv.SlotSignature, Path: path, ManagementKey: key})
			} else {
				response, err = service.CertDelete(context.Background(), DeleteRequest{Global: options, Slot: piv.SlotSignature, Yes: tc.confirm, DryRun: tc.dryRun, ManagementKey: key})
			}
			if tc.refused {
				if err == nil {
					t.Fatal("expected deletion to require confirmation")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				result := response.Result.(MutationResult)
				if result.Changed != tc.changed || result.DryRun != tc.dryRun {
					t.Fatalf("unexpected mutation result %+v", result)
				}
				if tc.source == 0 && (len(result.Notes) != 1 || !strings.Contains(result.Notes[0], "already absent")) {
					t.Fatalf("missing absent result note: %+v", result)
				}
			}
			if hasAPDU(card.Card, 0xDB) != tc.changed || hasAPDU(card.Card, 0x87) != tc.changed {
				t.Fatal("unexpected certificate authentication or write")
			}
			transactions := 1
			if tc.changed {
				transactions++
			}
			requireCertificateObjectReads(t, card.Card, transactions, piv.ObjectCertDigitalSig, mirror)
			card.requireClosed(t, transactions)
		})
	}
}

func newCertificateMutationTestService(t *testing.T, reader string) (*certificateTransactionCard, *MutationService, GlobalOptions) {
	t.Helper()
	card := &certificateTransactionCard{Card: emulator.NewCard()}
	stubSelect(card.Card)
	card.RegisterHandler(nil, func(c *emulator.Card, raw []byte) ([]byte, error) {
		if !c.InTransaction {
			t.Errorf("certificate operation APDU %02X transmitted outside the transaction", raw[1])
		}
		return nil, emulator.ErrUnhandled
	})
	targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{
		reader: func() piv.Card { return card },
	}}, nil, nil, io.Discard)
	planner := NewOperationPlanner(bytes.NewReader(nil), io.Discard)
	return card, NewMutationService(targets, planner, bytes.NewReader(nil), io.Discard), GlobalOptions{Reader: reader, NonInteractive: true}
}

type certificateTransactionCard struct {
	*emulator.Card
	begins, ends int
	beginErr     error
	endErr       error
	endErrAt     int
	directAPDUs  bool
}

func (c *certificateTransactionCard) DirectAPDUResponses(transport any) bool {
	return c.directAPDUs && c == transport
}

func (c *certificateTransactionCard) Begin() error {
	c.begins++
	if c.beginErr != nil {
		return c.beginErr
	}
	return c.Card.Begin()
}

func (c *certificateTransactionCard) End() error {
	c.ends++
	err := c.Card.End()
	if c.endErrAt == 0 || c.endErrAt == c.ends {
		return errors.Join(err, c.endErr)
	}
	return err
}

func (c *certificateTransactionCard) Close() error {
	if c.InTransaction {
		return errors.New("test card closed before ending its transaction")
	}
	return c.Card.Close()
}

func (c *certificateTransactionCard) requireClosed(t *testing.T, wantSlotTransactions int) {
	t.Helper()
	wantTransactions := 1 + wantSlotTransactions // Initial reader SELECT has its own scope.
	if !c.Closed || c.InTransaction || c.begins != wantTransactions || c.ends != wantTransactions {
		t.Fatalf("transaction begins=%d ends=%d active=%t card closed=%t", c.begins, c.ends, c.InTransaction, c.Closed)
	}
}

func stubCertificateObjects(card *emulator.Card, objects map[uint][]byte) {
	card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		command, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		for tag, object := range objects {
			if bytes.Equal(command.Data, certificateObjectQuery(tag)) {
				return emulator.BuildSuccessResponse(object), nil
			}
		}
		return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
	})
}

func requireCertificateObjectReads(t *testing.T, card *emulator.Card, wantReads int, tags ...uint) {
	t.Helper()
	for _, tag := range tags {
		reads := 0
		for _, raw := range card.TransmittedCommands {
			if raw[1] != 0xCB {
				continue
			}
			command, err := iso7816.ParseCommand(raw)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(command.Data, certificateObjectQuery(tag)) {
				reads++
			}
		}
		if reads != wantReads {
			t.Fatalf("GET DATA %06X reads = %d, want %d", tag, reads, wantReads)
		}
	}
}

func certificateObjectQuery(tag uint) []byte {
	return iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(tag))
}

func certificateTestObject(der []byte) []byte {
	return certificateTestObjectWithInfo(der, 0)
}

func certificateTestObjectWithInfo(der []byte, info byte) []byte {
	content := iso7816.EncodeTLV(0x70, der)
	content = append(content, iso7816.EncodeTLV(0x71, []byte{info})...)
	content = append(content, iso7816.EncodeTLV(0xFE, nil)...)
	return iso7816.EncodeTLV(0x53, content)
}

func testCertificateTemplate(t *testing.T, der []byte) []byte {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	point, err := cert.PublicKey.(*ecdsa.PublicKey).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
}

func testMixedCertificateObject(t *testing.T, der []byte) []byte {
	t.Helper()
	outer, _, err := iso7816.ParseTLV(testCertificateTemplate(t, der))
	if err != nil {
		t.Fatal(err)
	}
	cert := iso7816.EncodeTLV(0x70, der)
	return iso7816.EncodeTLV(0x53, append(cert, outer.Value...))
}

func writeCertificateTestInput(t *testing.T, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cert.der")
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCertificateReplacementErrorMapping(t *testing.T) {
	writeErr := iso7816.StatusError(iso7816.SwMemoryFailure)
	err := &adapters.SlotMutationError{
		Slot: piv.SlotSignature, Operation: "install certificate", Stage: adapters.StageWriteCertificate,
		CertificateWriteAttempted: true,
		Err:                       &adapters.CertificateReplacementError{Outcome: adapters.CertificatePreviousRestored, Err: writeErr},
	}
	got := (&ErrorMapper{}).Map(err)
	if got.Code != "partial-failure" || got.ExitCode != 7 || !errors.Is(got, writeErr) ||
		!strings.Contains(got.Message, "previous certificate restored") || !strings.Contains(got.Hint, "piv cert export 9c using the same --reader and --adapter options") {
		t.Fatalf("unexpected certificate replacement error: %+v", got)
	}
}
