package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestStandardCertificateImportAndHistoricalOpaqueRemoval(t *testing.T) {
	options := GlobalOptions{Reader: "Standard Token", Adapter: "standard", NonInteractive: true}
	initial := []byte{0xF0, 0x12, 0x20}
	valid := mustTestCertificate(t)
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(valid, &outer); err != nil {
		t.Fatal(err)
	}
	outer.FullBytes = nil
	outer.Bytes = append(bytes.Clone(outer.Bytes), asn1.NullBytes...)
	withExtraField, err := asn1.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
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
		name          string
		current, data []byte
		want          error
	}{
		{name: "malformed", data: initial, want: adapters.ErrInvalidCertificate},
		{name: "extra field after signature", data: withExtraField, want: adapters.ErrInvalidCertificate},
		{name: "same malformed bytes", current: certificateTestObject(initial), data: initial, want: adapters.ErrInvalidCertificate},
		{name: "no evidence", data: mustTestCertificate(t), want: adapters.ErrCertificateKeyUnavailable},
		{name: "certificate alone", current: certificateTestObject(valid), data: valid, want: adapters.ErrCertificateKeyUnavailable},
		{name: "only template", current: testCertificateTemplate(t, valid), data: valid, want: adapters.ErrCertificateKeyStorageUnavailable},
		{name: "different key", current: testCertificateTemplate(t, valid), data: mustTestCertificate(t), want: adapters.ErrCertificateKeyMismatch},
		{name: "matching historical mixed object", current: testMixedCertificateObject(t, valid), data: valid},
	} {
		for _, raw := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/raw=%t", tc.name, raw), func(t *testing.T) {
				h := newNEOHarness(t)
				if tc.current != nil {
					h.objects[piv.ObjectCertDigitalSig] = bytes.Clone(tc.current)
				}
				targets := newPQCResolver(h.card, options.Reader)
				operations := NewMutationService(targets, nil, bytes.NewReader(nil), io.Discard)
				path := writeCertificateTestInput(t, tc.data)
				response, err := operations.CertImport(context.Background(), CertImportRequest{Global: options, Slot: piv.SlotSignature, Path: path, Raw: raw})
				if !errors.Is(err, tc.want) || err == nil && response.Result.(MutationResult).Changed {
					t.Fatalf("certificate import = %+v, %v; want %v", response.Result, err, tc.want)
				}
				if errors.Is(tc.want, adapters.ErrInvalidCertificate) && len(h.card.TransmittedCommands) != 0 {
					t.Fatal("malformed certificate reached the reader")
				}
				if hasAPDU(h.card, 0xDB) || hasAPDU(h.card, 0x87) || !bytes.Equal(h.objects[piv.ObjectCertDigitalSig], tc.current) {
					t.Fatal("certificate import unexpectedly changed standard storage")
				}
			})
		}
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
