package app

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestManagedKeyAgreementCertificateLifecycle(t *testing.T) {
	const credentials = "PIV_TEST_AGREEMENT_CERT_MANAGEMENT_KEY"
	t.Setenv(credentials, "01020304050607080102030405060708")
	for _, tc := range []struct {
		name      string
		algorithm byte
		keyTag    uint
	}{
		{"x25519", piv.AlgX25519, 0x86},
		{"mlkem768", piv.AlgMLKEM768, 0x88},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join("..", "..", "..", "piv", "testdata", fmt.Sprintf("key-agreement-%s.der", tc.name))
			der, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			key, err := adapters.ParseCertificateImportKey(der)
			if err != nil {
				t.Fatal(err)
			}
			opaque, ok := key.(*piv.OpaquePublicKey)
			if !ok || opaque.Algorithm != tc.algorithm {
				t.Fatalf("unexpected certificate key %T", key)
			}

			slot := piv.SlotKeyManagement
			tag, err := piv.ObjectIDForSlot(slot)
			if err != nil {
				t.Fatal(err)
			}
			objects := map[uint][]byte{}
			card := emulator.NewCard()
			stubSelect(card)
			stubSlotMetadata(card, tc.algorithm, iso7816.EncodeTLV(tc.keyTag, opaque.Raw))
			stubCertificateObjects(card, objects)
			var writes int
			var pending []byte
			card.RegisterINSHandler(0xDB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				command, err := iso7816.ParseCommand(raw)
				if err != nil {
					return nil, err
				}
				pending = append(pending, command.Data...)
				if command.Cla == 0 {
					prefix := certificateObjectQuery(tag)
					if !bytes.HasPrefix(pending, prefix) {
						return nil, fmt.Errorf("unexpected certificate object")
					}
					objects[tag] = bytes.Clone(pending[len(prefix):])
					pending = nil
					writes++
				}
				return emulator.BuildSuccessResponse(nil), nil
			})
			enqueueManagementAuthPair(card, 2)
			ctx := context.Background()
			resolver := newPQCResolver(card, "")
			info := NewInfoService(resolver)
			mutations := NewMutationService(resolver, NewOperationPlanner(bytes.NewReader(nil), nil), bytes.NewReader(nil), nil)
			global := GlobalOptions{Reader: "YubiKey Test", NonInteractive: true}
			managementKey := SecretRequest{EnvVar: credentials}
			request := CertImportRequest{Global: global, Slot: slot, Path: path, ManagementKey: managementKey}
			for n := range 2 {
				response, err := mutations.CertImport(ctx, request)
				if err != nil {
					t.Fatal(err)
				}
				if response.Result.(MutationResult).Changed != (n == 0) || writes != 1 {
					t.Fatalf("unexpected import result = %+v, writes=%d", response.Result, writes)
				}
			}
			response, err := info.SlotShow(ctx, SlotRequest{Global: global, Slot: slot})
			if err != nil || !response.Result.(SlotShowResult).Slot.CertPresent {
				t.Fatalf("slot inspection = %+v, %v", response.Result, err)
			}
			response, err = info.CertExport(ctx, ExportRequest{Global: global, Slot: slot, Format: "der"})
			if err != nil || !bytes.Equal(response.rawOutput, der) {
				t.Fatalf("certificate export did not round-trip: %v", err)
			}
			response, err = mutations.CertDelete(ctx, DeleteRequest{Global: global, Slot: slot, Yes: true, ManagementKey: managementKey})
			if err != nil || !response.Result.(MutationResult).Changed || writes != 2 {
				t.Fatalf("certificate deletion = %+v, %v, writes=%d", response.Result, err, writes)
			}
			_, err = info.CertExport(ctx, ExportRequest{Global: global, Slot: slot})
			var cliErr *CLIError
			if !errors.As(err, &cliErr) || cliErr.Code != "not-found" {
				t.Fatalf("expected missing certificate: %v", err)
			}
			response, err = info.KeyPublic(ctx, ExportRequest{Global: global, Slot: slot, Format: "pem"})
			if err != nil {
				t.Fatal(err)
			}
			block, _ := pem.Decode(response.rawOutput)
			if block == nil || block.Type != "PUBLIC KEY" {
				t.Fatal("missing PKIX PEM data")
			}
			exported, err := piv.ParsePKIXPublicKey(block.Bytes)
			if err != nil || !piv.PublicKeysEqual(exported, key) {
				t.Fatalf("key changed after certificate deletion: %v", err)
			}
		})
	}
}
