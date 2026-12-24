package sim_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionAdminDiscovery(t *testing.T) {
	d, _ := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion")
	client, _, conn := selectTestCard(t, d)
	selectPIV := iso7816.Command{
		Ins: 0xa4, P1: 0x04, Data: []byte{0xa0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00}, Le: 256,
	}
	wantFCI := []byte{
		0x61, 0x11, 0x4f, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
		0x79, 0x07, 0x4f, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08,
	}
	if got := assertFusionAPDU(t, conn, selectPIV.Bytes(), 0x9000); !bytes.Equal(got, wantFCI) {
		t.Fatalf("PIV SELECT FCI = %X, want %X", got, wantFCI)
	}
	assertFusionAPDU(t, conn, []byte{0x81, 0xcb, 0xdf, 0x30, 0x08}, 0x6881)
	selectFusionAdmin(t, conn)
	absent := iso7816.Command{Cla: 0x81, Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x4d, []byte{0xff, 0xf3, 0x23}), Le: 256}
	assertFusionAPDU(t, conn, absent.Bytes(), 0x6a82)
	discovery, err := hex.DecodeString("7E124F0BA0000003080000100001005F2F025800")
	if err != nil {
		t.Fatal(err)
	}
	if got := testReadObject(t, client, 0x7e); !bytes.Equal(got, discovery) {
		t.Fatalf("Discovery = %X, want %X", got, discovery)
	}
	for _, tc := range []struct {
		selector byte
		le       byte
		want     string
	}{
		{0x30, 0x08, "DF30 05 76342E3030"},
		{0x34, 0x00, `FFF344 FFF343 FFF342 FFF341 FFF340
			FFF373 FFF372 FFF371 FFF370 FFF36F FFF36E FFF36D FFF36C FFF36B FFF36A
			FFF369 FFF368 FFF367 FFF366 FFF365 FFF364 FFF363 FFF362 FFF361 FFF360
			FFF39E FFF39D FFF39C FFF39A FFF357 FFF356 FFF355 FFF354 FFF353 FFF352 FFF351
			FFF304 FFF322 FFF30D FFF321 FFF320 FFF31F FFF31E FFF31D FFF31C FFF31B
			FFF31A FFF319 FFF318 FFF317 FFF316 FFF315 FFF314 FFF313 FFF312 FFF311 FFF310
			FFF327 FFF30E FFF306 FFF301 FFF30B FFF30A FFF30F FFF308 FFF309 FFF303
			FFF305 FFF302 FFF307`},
		{0x35, 0x00, `FF9023 FF9022 FF9021 FF9020 FF901F FF901E FF901D FF901C FF901B
			FF901A FF9019 FF9018 FF9017 FF9016 FF9015 FF9014 FF9013 FF9012 FF9011 FF9010
			FF9004 FF840E FF900E FF900D FF900C FF840B FF900A`},
		{0x39, 0x04, "00 01 AC B8"},
	} {
		want, err := hex.DecodeString(strings.Join(strings.Fields(tc.want), ""))
		if err != nil {
			t.Fatal(err)
		}
		got := assertFusionAPDU(t, conn, []byte{0x81, 0xcb, 0xdf, tc.selector, tc.le}, 0x9000)
		if !bytes.Equal(got, want) {
			t.Fatalf("DF%02X response = %X, want %X", tc.selector, got, want)
		}
		if tc.selector == 0x34 || tc.selector == 0x35 {
			for i := 0; i < len(want); i += 3 {
				tag := uint(want[i])<<16 | uint(want[i+1])<<8 | uint(want[i+2])
				assertFusionAdminDescriptor(t, conn, tag)
			}
		}
		if tc.selector == 0x34 {
			for i := 0; i < len(want); i += 3 {
				suffix := want[i+2]
				status := uint16(0x6a80)
				if suffix == 0x55 || suffix == 0x56 {
					status = 0x9000
				}
				assertFusionPublicStatus(t, client, 0xfff300|uint(suffix), status)
				status = 0x6a82
				if suffix <= 0x22 && suffix != 0x04 {
					status = 0x6a80
				}
				assertFusionPublicStatus(t, client, 0x5fc100|uint(suffix), status)
			}
		}
	}
	if d.Info().Revision != 1 {
		t.Fatal("admin discovery changed persistent state")
	}
}

func TestFusionDiscoveryKeepsReadAndWriteCoverageSeparate(t *testing.T) {
	for _, tag := range []uint{0xfff344, 0xfff355, 0xfff356, 0x5fc104} {
		t.Run(fmt.Sprintf("%06X", tag), func(t *testing.T) {
			d, kit := createCard(t, store.NewMemory(), "fusion-public@1")
			_, client := selectedCard(t, d)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			if err := client.PutData(tag, []byte{0x53, 0x00}); !errors.Is(err, sim.ErrUnmodeled) {
				t.Fatalf("PUT DATA %X = %v, want ErrUnmodeled", tag, err)
			}
			if d.Info().Revision != 1 {
				t.Fatal("unmodeled write changed persistent state")
			}
		})
	}
	d, _ := createCard(t, store.NewMemory(), "fusion-public@1")
	_, client := selectedCard(t, d)
	assertUnmodeledObject(t, d, client, 0xfff324)
}

func TestFusionReadOnlyImages(t *testing.T) {
	for _, fixture := range []struct {
		name                      string
		chuid, certificates       bool
		pinLeft, pukLeft, mgmLeft int
	}{
		{name: "public", pinLeft: 5, pukLeft: 5, mgmLeft: 16},
		{name: "ordinary", chuid: true, certificates: true, pinLeft: 5, pukLeft: 5, mgmLeft: 16},
		{name: "blocked", chuid: true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			image := testImage(t, "fusion-public@1")
			if fixture.chuid {
				image.Cells["chuid"] = catalog.CellSpec{ArtifactID: "chuid-synthetic@1"}
				image.Retries = catalog.RetrySpec{
					PIN: &catalog.RetryInit{Max: 5, Left: fixture.pinLeft},
					PUK: &catalog.RetryInit{Max: 5, Left: fixture.pukLeft},
					MGM: &catalog.RetryInit{Max: 16, Left: fixture.mgmLeft},
				}
			}
			if fixture.certificates {
				cert := catalog.CellSpec{ArtifactID: "certificate-synthetic@1"}
				image.Cells["slot9a-cert"], image.Cells["slot9c-cert"] = cert, cert
			}
			d, kit := createTestCardFromSpec(t, store.NewMemory(), "fusion", image)
			client, rt, conn := selectTestCard(t, d)
			ident, err := adapters.ReadTokenIdentity(rt)
			if err != nil || ident.LabelError != nil ||
				ident.SerialError != nil || string(ident.SerialNumber) != fmt.Sprintf("%08X", d.Info().Serial) ||
				ident.Label != "IDPrime PIV #"+string(ident.SerialNumber) {
				t.Fatalf("Fusion identity = %+v, %v", ident, err)
			}
			assertFusionObjectPair(t, client, 0x5fff12, 0xfff355, true)
			if label := testReadObject(t, client, 0xfff355); len(label) != 64 || !bytes.HasPrefix(label, []byte{0x53, 0x3e}) {
				t.Fatal("FFF355 label has an unexpected object envelope")
			}
			if serial := testReadObject(t, client, 0xfff356); !bytes.Equal(serial, iso7816.EncodeTLV(0x53, ident.SerialNumber)) {
				t.Fatal("FFF356 differs from the vendor serial payload")
			}
			vendor := assertFusionAPDU(t, conn, []byte{0x82, 0xca, 0x01, 0x04, 0x00}, 0x9000)
			if !bytes.Equal(vendor, append([]byte{0x01, 0x04, 0x08}, ident.SerialNumber...)) {
				t.Fatal("vendor serial has an unexpected envelope")
			}
			assertFusionObjectPair(t, client, piv.ObjectCHUID, 0xfff302, fixture.chuid)
			assertFusionObjectPair(t, client, piv.ObjectCertPIVAuth, 0xfff305, fixture.certificates)
			assertFusionObjectPair(t, client, piv.ObjectCertDigitalSig, 0xfff30a, fixture.certificates)
			assertFusionObjectPair(t, client, piv.ObjectCertKeyMgmt, 0xfff30b, false)
			assertFusionObjectPair(t, client, piv.ObjectCertCardAuth, 0xfff301, false)
			assertFusionPublicStatus(t, client, 0xfff323, 0x6a82)

			assertFusionAPDU(t, conn, []byte{0x00, 0x20, 0x00, 0x80, 0x00}, 0x63c0|uint16(fixture.pinLeft))
			assertFusionAPDU(t, conn, []byte{0x00, 0x20, 0x00, 0x80}, 0x63c0|uint16(fixture.pinLeft))
			assertFusionAPDU(t, conn, []byte{0x00, 0x20, 0x00, 0x81, 0x00}, 0x6a88)
			assertFusionAPDU(t, conn, []byte{0x00, 0x20, 0x00, 0x81}, 0x6a88)
			assertFusionAPDU(t, conn, []byte{0x00, 0x20, 0x00, 0x80, 0x01}, 0x6700)
			malformed := &iso7816.Command{Ins: 0x20, P2: 0x80, Data: reference(kit.PIN()), Le: 256}
			assertFusionAPDU(t, conn, malformed.Bytes(), 0x6700)
			if status, err := client.PINStatus(piv.PINTypeCard); err != nil || status.RetriesLeft != fixture.pinLeft || status.Blocked != (fixture.pinLeft == 0) {
				t.Fatalf("SDK PIN status = %+v, %v", status, err)
			}
			if _, err := client.PINStatus(piv.PINTypePUK); !iso7816.IsStatus(err, 0x6a88) {
				t.Fatalf("SDK empty VERIFY PUK = %v", err)
			}
			selectFusionAdmin(t, conn)
			for _, credential := range []struct {
				selector      uint
				length        int
				maximum, left int
				tags          []uint
				descriptors   []uint
			}{
				{0xff8180, 58, 5, fixture.pinLeft, []uint{0xe2, 0x9a, 0x9b, 0x99, 0x9c, 0x9d, 0x9e, 0x91}, []uint{0xa0, 0x83}},
				{0xff8181, 57, 5, fixture.pukLeft, []uint{0xe2, 0x9a, 0x9b, 0x99, 0x9c, 0x9d, 0x9e, 0x91}, []uint{0xa0, 0x83}},
				{0xff840b, 40, 16, fixture.mgmLeft, []uint{0xe2, 0x9a, 0x9b, 0x99, 0x9c, 0x80}, []uint{0xa0, 0x83, 0x8a}},
			} {
				cmd := iso7816.Command{Cla: 0x81, Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x4d, iso7816.EncodeTag(credential.selector)), Le: 256}
				data := assertFusionAPDU(t, conn, cmd.Bytes(), 0x9000)
				if len(data) != credential.length {
					t.Fatalf("metadata for %X length = %d, want %d", credential.selector, len(data), credential.length)
				}
				fields := assertFusionTLVTags(t, data, credential.tags)
				inner := assertFusionTLVTags(t, fields[0].Value, credential.descriptors)
				assertFusionTLVTags(t, inner[0].Value, []uint{0x8c, 0xa1})
				if !bytes.Equal(fields[1].Value, []byte{byte(credential.maximum)}) ||
					!bytes.Equal(fields[2].Value, []byte{byte(credential.left)}) {
					t.Fatalf("metadata for %X did not use the seeded retry counts", credential.selector)
				}
			}

			for pinType, left := range map[piv.PINType]int{piv.PINTypeCard: fixture.pinLeft, piv.PINTypePUK: fixture.pukLeft} {
				status, err := admin.ReadPINStatus(rt, pinType)
				if err != nil || status.RetriesLeft != left || status.MaxRetries != 5 || status.Blocked != (left == 0) {
					t.Fatalf("adapter reference %02X status = %+v, %v", pinType, status, err)
				}
			}
			if status, err := admin.ReadManagementKeyStatus(rt); err != nil || status.RetriesLeft != fixture.mgmLeft ||
				status.MaxRetries != 16 || status.Blocked != (fixture.mgmLeft == 0) {
				t.Fatalf("adapter management status = %+v, %v", status, err)
			}
			if d.Info().Revision != 1 {
				t.Fatal("read-only probes changed persistent state")
			}
		})
	}
}

func selectFusionAdmin(t *testing.T, conn *sim.Conn) {
	t.Helper()
	cmd := iso7816.Command{
		Cla: 1, Ins: 0xa4, P1: 4, Le: -1,
		Data: []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 2, 0},
	}
	assertFusionAPDU(t, conn, cmd.Bytes(), 0x9000)
}

func assertFusionAdminDescriptor(t *testing.T, conn *sim.Conn, tag uint) {
	t.Helper()
	cmd := iso7816.Command{Cla: 0x81, Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x4d, iso7816.EncodeTag(tag)), Le: 256}
	data := assertFusionAPDU(t, conn, cmd.Bytes(), 0x9000)
	var length int
	switch {
	case tag>>8 == 0xfff3:
		length = 33
		if byte(tag) >= 0x40 {
			length = 34
		}
		fields := assertFusionTLVTags(t, data, []uint{0xe2})
		descriptor := assertFusionTLVTags(t, fields[0].Value, []uint{0xa0, 0x83, 0x84, 0x8a, 0x80, 0x81})
		if tag == 0xfff301 && !bytes.Equal(descriptor[2].Value, []byte{0x5f, 0xc1, 0x01}) {
			t.Fatal("Card Authentication admin descriptor has the wrong standard object reference")
		}
	case tag == 0xff840b || tag == 0xff840e:
		length = 39
		if tag == 0xff840b {
			length = 40
		}
		assertFusionTLVTags(t, data, []uint{0xe2, 0x9a, 0x9b, 0x99, 0x9c, 0x80})
	default:
		length = 37
		if tag == 0xff9004 {
			length = 39
		} else if tag < 0xff9010 {
			length = 38
		}
		assertFusionTLVTags(t, data, []uint{0xe2, 0x99, 0x9c, 0x80, 0x9d})
	}
	if len(data) != length {
		t.Fatalf("admin descriptor %06X has %d bytes, want %d", tag, len(data), length)
	}
}

func assertFusionPublicStatus(t *testing.T, client *piv.Client, tag uint, want uint16) {
	t.Helper()
	_, err := client.GetData(tag)
	if want == 0x9000 && err == nil {
		return
	}
	if status, ok := piv.CommandResponseStatus(err); !ok || status != want {
		t.Fatalf("GET DATA %X = %v, want %04X", tag, err, want)
	}
}

func assertFusionTLVTags(t *testing.T, data []byte, want []uint) []*iso7816.TLV {
	t.Helper()
	fields, err := iso7816.ParseAllTLV(data)
	if err != nil {
		t.Fatal(err)
	}
	tags := make([]uint, 0, len(fields))
	for _, field := range fields {
		tags = append(tags, field.Tag)
	}
	if !slices.Equal(tags, want) {
		t.Fatalf("metadata tags = %X, want %X", tags, want)
	}
	return fields
}

func assertFusionObjectPair(t *testing.T, client *piv.Client, standard, mirror uint, present bool) {
	t.Helper()
	value, err := client.GetData(standard)
	alias, aliasErr := client.GetData(mirror)
	if present {
		if err != nil || aliasErr != nil || len(value) == 0 || !bytes.Equal(value, alias) {
			t.Fatalf("%X/%X present views disagree: %v, %v", standard, mirror, err, aliasErr)
		}
		return
	}
	if !iso7816.IsStatus(err, 0x6a80) || !iso7816.IsStatus(aliasErr, 0x6a80) {
		t.Fatalf("%X/%X missing views = %v, %v", standard, mirror, err, aliasErr)
	}
}

func assertFusionAPDU(t *testing.T, conn *sim.Conn, cmd []byte, want uint16) []byte {
	t.Helper()
	raw, err := conn.Transmit(cmd)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := iso7816.ParseResponse(raw)
	if err != nil || resp.StatusWord() != want {
		t.Fatalf("APDU %X response = %X, %v; want %04X", cmd[:4], raw, err, want)
	}
	return resp.Data
}
