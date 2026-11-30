package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestStandardOpaqueCertificateLifecycle(t *testing.T) {
	options := GlobalOptions{Reader: "Standard Token", Adapter: "standard", NonInteractive: true}
	initial := []byte{0xF0, 0x12, 0x20}
	setup := func(t *testing.T, current []byte) (*emulator.Card, *MutationService, *InfoService) {
		t.Helper()
		h := newNEOHarness(t)
		if current != nil {
			h.objects[piv.ObjectCertDigitalSig] = certificateTestObject(current)
		}
		targets := newPQCResolver(h.card, options.Reader)
		operations := NewMutationService(targets, NewOperationPlanner(bytes.NewReader(nil), io.Discard), bytes.NewReader(nil), io.Discard)
		return h.card, operations, NewInfoService(targets)
	}
	for _, tc := range []struct {
		name    string
		current []byte
		data    []byte
		changed bool
	}{
		{name: "first", data: initial, changed: true},
		{name: "same bytes", current: initial, data: initial},
		{name: "replacement", current: initial, data: []byte{0xF1, 0x13, 0x0A}, changed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, operations, info := setup(t, tc.current)
			path := writeCertificateTestInput(t, tc.data)
			response, err := operations.CertImport(context.Background(), CertImportRequest{Global: options, Slot: piv.SlotSignature, Path: path, Raw: true})
			if err != nil || response.Result.(MutationResult).Changed != tc.changed {
				t.Fatalf("raw certificate import = %+v, %v", response.Result, err)
			}
			if hasAPDU(card, 0xDB) != tc.changed || hasAPDU(card, 0x87) {
				t.Fatal("unexpected write or authentication for standard certificate import")
			}
			exported, err := info.CertExport(context.Background(), ExportRequest{Global: options, Slot: piv.SlotSignature, Format: "der"})
			if err != nil || !bytes.Equal(exported.rawOutput, tc.data) {
				t.Fatalf("raw certificate export = %X, %v", exported.rawOutput, err)
			}
		})
	}
	_, operations, info := setup(t, initial)
	for _, wantChanged := range []bool{true, false} {
		response, err := operations.CertDelete(context.Background(), DeleteRequest{Global: options, Slot: piv.SlotSignature, Yes: true})
		if err != nil || response.Result.(MutationResult).Changed != wantChanged {
			t.Fatalf("raw certificate deletion = %+v, %v", response.Result, err)
		}
	}
	if _, err := info.CertExport(context.Background(), ExportRequest{Global: options, Slot: piv.SlotSignature}); err == nil || (&ErrorMapper{}).Map(err).Code != "not-found" {
		t.Fatalf("deleted certificate export error = %v, want not-found", err)
	}
}

func TestStandardCompressedCertificateAndPublicKeyExports(t *testing.T) {
	der := mustTestCertificate(t)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(der); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	object := certificateTestObjectWithInfo(compressed.Bytes(), 1)
	wantKey, err := piv.CertificatePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	const reader = "Standard Token"
	for _, format := range []string{"der", "pem", "public key"} {
		t.Run(format, func(t *testing.T) {
			card := emulator.NewCard()
			stubSelect(card)
			stubCertificateObjects(card, map[uint][]byte{piv.ObjectCertDigitalSig: object})
			info := NewInfoService(newPQCResolver(card, reader))
			request := ExportRequest{Global: GlobalOptions{Reader: reader, Adapter: "standard", NonInteractive: true}, Slot: piv.SlotSignature, Format: format}
			if format == "public key" {
				request.Format = "der"
				response, err := info.KeyPublic(context.Background(), request)
				if err != nil {
					t.Fatal(err)
				}
				key, err := x509.ParsePKIXPublicKey(response.rawOutput)
				if err != nil || !piv.PublicKeysEqual(key, wantKey) {
					t.Fatalf("certificate-derived public key = %v, %v", key, err)
				}
			} else {
				response, err := info.CertExport(context.Background(), request)
				if err != nil {
					t.Fatal(err)
				}
				got := response.rawOutput
				if format == "pem" {
					block, _ := pem.Decode(got)
					if block == nil || block.Type != "CERTIFICATE" {
						t.Fatalf("invalid PEM certificate %q", got)
					}
					got = block.Bytes
				}
				if !bytes.Equal(got, der) {
					t.Fatal("certificate export did not decode the compressed tag 70")
				}
			}
			requireCertificateObjectReads(t, card, 1, piv.ObjectCertDigitalSig)
		})
	}
}

func TestCertExportPreservesInspectionErrorClassification(t *testing.T) {
	disconnected := &pcsc.Error{Op: "transmit", Err: errors.New("test card disconnected")}
	for _, tc := range []struct {
		name      string
		data      []byte
		status    uint16
		transport error
		wantCode  string
	}{
		{name: "missing", status: iso7816.SwReferencedDataNotFound, wantCode: "not-found"},
		{name: "empty slot object", data: []byte{0x53, 0x00}, status: iso7816.SwSuccess, wantCode: "not-found"},
		{name: "access denied", status: iso7816.SwSecurityNotSatisfied, wantCode: "authentication-failed"},
		{name: "transport failure", transport: disconnected, wantCode: "transport-failure"},
		{name: "malformed container", data: []byte{0x53, 0x01, 0x70}, status: iso7816.SwSuccess, wantCode: "invalid-public-object"},
		{name: "empty certificate payload", data: certificateTestObject(nil), status: iso7816.SwSuccess, wantCode: "invalid-public-object"},
		{name: "invalid GZIP", data: certificateTestObjectWithInfo([]byte{1, 2}, 1), status: iso7816.SwSuccess, wantCode: "invalid-public-object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			stubSelect(card)
			if tc.transport != nil {
				card.RegisterINSHandler(0xCB, func(*emulator.Card, []byte) ([]byte, error) { return nil, tc.transport })
			} else {
				card.SetResponse(0xCB, tc.data, tc.status)
			}
			info := NewInfoService(newPQCResolver(card, "Standard Token"))
			_, err := info.CertExport(context.Background(), ExportRequest{Global: GlobalOptions{Reader: "Standard Token", Adapter: "standard", NonInteractive: true}, Slot: piv.SlotSignature})
			if got := (&ErrorMapper{}).Map(err); got == nil || got.Code != tc.wantCode {
				t.Fatalf("mapped certificate export error = %+v, want %s", got, tc.wantCode)
			}
			requireCertificateObjectReads(t, card, 1, piv.ObjectCertDigitalSig)
		})
	}
}
