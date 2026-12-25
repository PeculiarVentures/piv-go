package sim_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var updateAPDUBaseline = flag.Bool("update-simulator-apdu-baseline", false, "rewrite the simulator APDU baseline fixtures")

func TestSimulatorAPDUBaseline(t *testing.T) {
	for _, model := range []struct {
		name, image string
		mgmAlg      byte
	}{
		{"safenet-fusion-4.00", "fusion-public@1", piv.AlgAES128},
		{"yubikey-neo-3.4.9", "neo-crypto@2", piv.Alg3DES},
		{"yubikey-4-4.2.8", "yubikey4-crypto@2", piv.Alg3DES},
		{"yubikey-5c-nfc-5.4.3", "yubikey5c-nfc-5-4-3-crypto@3", piv.Alg3DES},
		{"yubikey-5c-nfc-5.7.3", "yubikey5c-nfc-5-7-3-crypto@1", piv.AlgAES192},
		{"yubikey-5c-nfc-5.7.4", "yubikey5c-nfc-5-7-4-crypto@2", piv.AlgAES192},
	} {
		t.Run(model.name, func(t *testing.T) {
			image := testImage(t, model.image)
			if image.Cells == nil {
				image.Cells = make(map[string]catalog.CellSpec)
			}
			image.Cells["chuid"] = catalog.CellSpec{ArtifactID: "chuid-synthetic@1"}
			d, kit := createCardFromSpec(t, store.NewMemory(), "baseline", image)
			conn, err := d.Connect()
			if err != nil {
				t.Fatal(err)
			}
			trace := &apduBaseline{t: t, device: d, conn: conn}
			fmt.Fprintf(&trace.log, "# %s\nATR %X\n", model.name, d.Info().ATR)
			trace.selectPIV()
			trace.credentials(kit)
			trace.readObject("read CHUID", piv.ObjectCHUID, 16)
			trace.readWithRejectedCommand()

			fusion := model.mgmAlg == piv.AlgAES128
			legacy := model.image == "neo-crypto@2" || model.image == "yubikey4-crypto@2"
			if fusion {
				trace.fusionIdentity()
			} else {
				trace.yubiKeyIdentity(legacy, model.image != "neo-crypto@2", model.image == "yubikey5c-nfc-5-7-4-crypto@2")
			}
			trace.certificateLifecycle(kit.MGM(), model.mgmAlg, fusion)
			trace.generateKey(fusion, legacy)

			trace.exchangeError("GET RESPONSE without pending data", []byte{0, 0xc0, 0, 0, 0}, sim.ErrUnmodeled)
			trace.exchangeError("VERIFY after unmodeled command", []byte{0, 0x20, 0, 0x80}, sim.ErrUnusable)
			problems := d.Problems()
			if !errors.Is(problems, sim.ErrUnmodeled) || errors.Is(problems, sim.ErrUnusedFaults) {
				t.Fatalf("simulator diagnostics = %v, want one unmodeled exchange and no unused faults", problems)
			}
			if d.Info().DroppedEvents != 0 {
				t.Fatal("event log overflowed during baseline exchange")
			}
			fmt.Fprintf(&trace.log, "Problems %s\n", problems)
			trace.compare(model.name)
		})
	}
}

type apduBaseline struct {
	t      *testing.T
	device *sim.Device
	conn   *sim.Conn
	log    strings.Builder
}

func (b *apduBaseline) selectPIV() {
	b.tx("select PIV", []byte{0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0})
}

func (b *apduBaseline) credentials(kit *sim.Credentials) {
	b.tx("initial PIN retries", []byte{0, 0x20, 0, 0x80})
	for _, attempt := range []struct{ name, pin string }{{"wrong PIN", "999999"}, {"correct PIN", kit.PIN()}} {
		cmd := iso7816.Command{Ins: 0x20, P2: 0x80, Data: reference(attempt.pin), Le: -1}
		b.exchange(attempt.name, cmd.Bytes(), apduField{offset: 5, size: len(attempt.pin)}, apduField{})
		b.tx("PIN status", []byte{0, 0x20, 0, 0x80})
	}
	b.tx("passive PUK status", []byte{0, 0x20, 0, 0x81})
}

func (b *apduBaseline) readWithRejectedCommand() {
	b.t.Helper()
	fault := sim.Fault{Class: sim.CommandGetData, Point: sim.FaultRejectBefore, Occurrence: 2}
	if err := b.device.InjectFault(fault); err != nil {
		b.t.Fatal(err)
	}
	cmd := baselineReadCommand(piv.ObjectCHUID, 256)
	b.tx("GET DATA before fault occurrence", cmd)
	b.tx("VERIFY does not count toward GET DATA fault", []byte{0, 0x20, 0, 0x80})
	problems := b.device.Problems()
	if !errors.Is(problems, sim.ErrUnusedFaults) {
		b.t.Fatalf("diagnostics before fault occurrence = %v, want ErrUnusedFaults", problems)
	}
	fmt.Fprintf(&b.log, "Problems %s\n", problems)
	b.exchangeError("GET DATA rejected before transmit", cmd, sim.ErrTransport)
	b.tx("retry GET DATA", cmd)
}

func (b *apduBaseline) fusionIdentity() {
	b.tx("unselected admin version", []byte{0x81, 0xcb, 0xdf, 0x30, 8})
	b.tx("select Fusion admin", []byte{1, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 2, 0})
	b.tx("Fusion admin version", []byte{0x81, 0xcb, 0xdf, 0x30, 8})
	b.tx("Fusion public-object list", []byte{0x81, 0xcb, 0xdf, 0x34, 0})
	b.tx("Fusion generation-object list", []byte{0x81, 0xcb, 0xdf, 0x35, 0})
	b.tx("Fusion PIN metadata", []byte{0x81, 0xcb, 0x3f, 0xff, 5, 0x4d, 3, 0xff, 0x81, 0x80, 0})
	b.tx("select Fusion vendor", []byte{2, 0xa4, 4, 0, 0})
	serial := fmt.Appendf(nil, "%08X", b.device.Info().Serial)
	b.exchange("Fusion vendor serial", []byte{0x82, 0xca, 1, 4, 0}, apduField{}, apduField{offset: 3, size: 8, want: serial})
	b.exchange("Fusion PIV serial", baselineReadCommand(0xfff356, 256), apduField{}, apduField{offset: 2, size: 8, want: serial})
	b.tx("Fusion discovery object", baselineReadCommand(0x7e, 256))
}

func (b *apduBaseline) yubiKeyIdentity(legacy, management, pagedConfig bool) {
	b.tx("YubiKey PIV version", []byte{0, 0xfd, 0, 0})
	serial := binary.BigEndian.AppendUint32(nil, b.device.Info().Serial)
	serialField := apduField{size: 4, want: serial}
	pivSerial := []byte{0, 0xf8, 0, 0}
	if legacy {
		b.tx("YubiKey PIV serial", pivSerial)
	} else {
		b.exchange("YubiKey PIV serial", pivSerial, apduField{}, serialField)
	}
	b.tx("YubiKey PIN metadata", []byte{0, 0xf7, 0, 0x80})
	b.tx("YubiKey PUK metadata", []byte{0, 0xf7, 0, 0x81})
	b.tx("YubiKey management key metadata", []byte{0, 0xf7, 0, 0x9b})
	b.tx("select YubiKey OTP", []byte{0, 0xa4, 4, 0, 7, 0xa0, 0, 0, 5, 0x27, 0x20, 1, 0})
	b.exchange("YubiKey OTP serial", []byte{0, 1, 0x10, 0}, apduField{}, serialField)
	if management {
		b.tx("select YubiKey Management", []byte{0, 0xa4, 4, 0, 8, 0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17})
		// Configuration carries the serial after one or two capability fields.
		serialField.offset = 6
		if pagedConfig {
			serialField.offset = 11
		} else if !legacy {
			serialField.offset = 7
		}
		b.exchange("YubiKey Management config page 0", []byte{0, 0x1d, 0, 0}, apduField{}, serialField)
		if pagedConfig {
			b.tx("YubiKey Management config page 1", []byte{0, 0x1d, 1, 0})
		}
	}
	b.selectPIV()
}

func (b *apduBaseline) certificateLifecycle(key []byte, algorithm byte, fusion bool) {
	b.t.Helper()
	const tag = piv.ObjectCertDigitalSig
	clearFrame := fusionImportPutFrames(tag, []byte{0x53, 0}, false)[0]
	b.tx("clear certificate without management authentication", clearFrame)
	b.authenticateManagement(key, algorithm)

	cert, ok := catalog.Builtin().Artifact("certificate-synthetic@1")
	if !ok {
		b.t.Fatal("missing synthetic certificate")
	}
	value := append(iso7816.EncodeTLV(0x70, cert.Data), 0x71, 1, 0, 0xfe, 0)
	object := iso7816.EncodeTLV(0x53, value)
	payload := append(fusionImportSelector(tag), object...)
	parts := slices.Collect(slices.Chunk(payload, 216))
	revision := b.device.Info().Revision
	for i, part := range parts {
		cmd := iso7816.Command{Ins: 0xdb, P1: 0x3f, P2: 0xff, Data: part, Le: 256}
		if i < len(parts)-1 {
			cmd.Cla = 0x10
			if !fusion {
				cmd.Le = -1
			}
		}
		if status := b.tx(fmt.Sprintf("write certificate frame %d", i+1), cmd.Bytes()).StatusWord(); status != iso7816.SwSuccess {
			b.t.Fatalf("write certificate frame %d: status %04X", i+1, status)
		}
	}
	if b.device.Info().Revision != revision+1 {
		b.t.Fatal("certificate write did not publish exactly one revision")
	}
	if got := b.readObject("read certificate with short Le", tag, 16); !bytes.Equal(got, object) {
		b.t.Fatal("certificate readback differs from the written object")
	}
	b.tx("clear certificate", clearFrame)
	b.tx("read cleared certificate", baselineReadCommand(tag, 256))
	if fusion {
		b.tx("read cleared Fusion certificate mirror", baselineReadCommand(0xfff30a, 256))
	}
}

func (b *apduBaseline) authenticateManagement(key []byte, algorithm byte) {
	b.t.Helper()
	var block cipher.Block
	var err error
	if algorithm == piv.Alg3DES {
		block, err = des.NewTripleDESCipher(key)
	} else {
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		b.t.Fatal(err)
	}
	size := block.BlockSize()
	cmd := iso7816.Command{Ins: 0x87, P1: algorithm, P2: byte(piv.SlotManagement), Data: []byte{0x7c, 2, 0x81, 0}, Le: 256}
	challenge := b.exchange("request management challenge", cmd.Bytes(), apduField{}, apduField{offset: 4, size: size})
	if challenge.StatusWord() != iso7816.SwSuccess || len(challenge.Data) != 4+size ||
		!bytes.Equal(challenge.Data[:4], []byte{0x7c, byte(size + 2), 0x81, byte(size)}) {
		b.t.Fatal("unexpected management challenge envelope")
	}
	proof := make([]byte, size)
	block.Encrypt(proof, challenge.Data[4:])
	cmd.Data = iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, proof))
	proofReply := b.exchange("answer management challenge", cmd.Bytes(), apduField{offset: 9, size: size}, apduField{})
	if proofReply.StatusWord() != iso7816.SwSuccess {
		b.t.Fatalf("management authentication returned %04X", proofReply.StatusWord())
	}
}

func (b *apduBaseline) generateKey(fusion, legacy bool) {
	b.t.Helper()
	cmd := iso7816.Command{Ins: 0x47, P2: byte(piv.SlotAuthentication), Data: []byte{0xac, 3, 0x80, 1, piv.AlgECCP256}, Le: 256}
	if fusion {
		cmd.Data[4] = piv.AlgRSA1024
		b.tx("Fusion RSA-1024 generation refused", cmd.Bytes())
		cmd.Data[4] = piv.AlgECCP384
		b.tx("Fusion P-384 generation without curve parameters", cmd.Bytes())
		b.tx("Fusion incomplete key metadata", []byte{0x81, 0xcb, 0x3f, 0xff, 5, 0x4d, 3, 0xff, 0x90, 0x0a, 0})
		return
	}
	// Preserve the public key template, field headers and uncompressed point marker.
	generated := b.exchange("generate YubiKey P-256 key", cmd.Bytes(), apduField{}, apduField{offset: 6, size: 64})
	if generated.StatusWord() != iso7816.SwSuccess || len(generated.Data) != 70 {
		b.t.Fatal("unexpected P-256 generation result")
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), generated.Data[5:]); err != nil {
		b.t.Fatalf("invalid generated P-256 point: %v", err)
	}
	metadata := []byte{0, 0xf7, 0, byte(piv.SlotAuthentication)}
	if legacy {
		b.tx("YubiKey slot key metadata", metadata)
	} else {
		b.exchange("YubiKey slot key metadata", metadata, apduField{}, apduField{offset: 15, size: 64, want: generated.Data[6:]})
	}
	b.tx("delete YubiKey slot key", []byte{0, 0xf6, 0xff, byte(piv.SlotAuthentication)})
}

func baselineReadCommand(tag uint, le int) []byte {
	cmd := iso7816.Command{Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(tag)), Le: le}
	return cmd.Bytes()
}

func (b *apduBaseline) readObject(label string, tag uint, le int) []byte {
	b.t.Helper()
	response := b.tx(label, baselineReadCommand(tag, le))
	data := append([]byte(nil), response.Data...)
	for i := 1; response.SW1 == 0x61; i++ {
		if i > 4 {
			b.t.Fatalf("too many continuations for %s", label)
		}
		response = b.tx(fmt.Sprintf("%s continuation %d", label, i), []byte{0, 0xc0, 0, 0, response.SW2})
		data = append(data, response.Data...)
	}
	if response.StatusWord() != iso7816.SwSuccess {
		b.t.Fatalf("%s: read returned status %04X", label, response.StatusWord())
	}
	return data
}

type apduField struct {
	offset, size int
	want         []byte
}

func (field apduField) wire(t *testing.T, label string, raw []byte) string {
	t.Helper()
	if field.size == 0 {
		return fmt.Sprintf("%X", raw)
	}
	end := field.offset + field.size
	if end > len(raw) || field.want != nil && !bytes.Equal(raw[field.offset:end], field.want) {
		t.Fatalf("%s: expected field of %d bytes at offset %d in %d-byte frame", label, field.size, field.offset, len(raw))
	}
	return fmt.Sprintf("%X%s%X", raw[:field.offset], strings.Repeat("xx", field.size), raw[end:])
}

func (b *apduBaseline) tx(label string, request []byte) *iso7816.Response {
	return b.exchange(label, request, apduField{}, apduField{})
}

func (b *apduBaseline) exchange(label string, request []byte, requestField, responseField apduField) *iso7816.Response {
	b.t.Helper()
	return b.record(label, request, requestField, responseField, nil)
}

func (b *apduBaseline) exchangeError(label string, request []byte, wantError error) {
	b.t.Helper()
	b.record(label, request, apduField{}, apduField{}, wantError)
}

func (b *apduBaseline) record(label string, request []byte, requestField, responseField apduField, wantError error) *iso7816.Response {
	b.t.Helper()
	previous := len(b.device.Events())
	reply, err := b.conn.Transmit(request)
	if !errors.Is(err, wantError) {
		b.t.Fatalf("%s: got exchange error %v, want %v", label, err, wantError)
	}
	fmt.Fprintf(&b.log, "%s\n  > %s\n", label, requestField.wire(b.t, label, request))
	var response *iso7816.Response
	if err != nil {
		var kind string
		switch {
		case errors.Is(err, sim.ErrTransport):
			kind = "ErrTransport"
		case errors.Is(err, sim.ErrUnmodeled):
			kind = "ErrUnmodeled"
		case errors.Is(err, sim.ErrUnusable):
			kind = "ErrUnusable"
		default:
			b.t.Fatalf("%s: unexpected transport error %T", label, err)
		}
		fmt.Fprintf(&b.log, "  ! %s not-transmitted=%t\n", kind, errors.Is(err, iso7816.ErrNotTransmitted))
		if reply != nil {
			b.t.Fatalf("%s: %s also returned an unexpected reply", label, kind)
		}
	} else {
		response, err = iso7816.ParseResponse(reply)
		if err != nil {
			b.t.Fatalf("%s: malformed APDU response: %v", label, err)
		}
		if responseField.size > 0 && responseField.offset+responseField.size > len(response.Data) {
			b.t.Fatalf("%s: response data is too short for the volatile field, status %04X", label, response.StatusWord())
		}
		fmt.Fprintf(&b.log, "  < %s\n", responseField.wire(b.t, label, reply))
	}
	events := b.device.Events()[previous:]
	for _, e := range events {
		fmt.Fprintf(&b.log, "  @ %s %s sw=%04X revision=%d->%d", e.Kind, e.Class, e.SW, e.RevisionBefore, e.RevisionAfter)
		if e.Selector != "" {
			fmt.Fprintf(&b.log, " selector=%s", e.Selector)
		}
		if e.Fault != "" {
			fmt.Fprintf(&b.log, " fault=%s", e.Fault)
		}
		for _, change := range e.CounterChanges {
			fmt.Fprintf(&b.log, " %s=%+v->%+v", change.Reference, change.Before, change.After)
		}
		b.log.WriteByte('\n')
	}
	return response
}

func (b *apduBaseline) compare(model string) {
	b.t.Helper()
	path := filepath.Join("testdata", "apdu-baseline", model+".txt")
	got := b.log.String()
	if *updateAPDUBaseline {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			b.t.Fatal(err)
		}
		return
	}
	fixture, err := os.ReadFile(path)
	if err != nil {
		b.t.Fatal(err)
	}
	want := strings.ReplaceAll(string(fixture), "\r\n", "\n")
	if got == want {
		return
	}
	wantLines, gotLines := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := range min(len(wantLines), len(gotLines)) {
		if gotLines[i] != wantLines[i] {
			b.t.Fatalf("%s:%d differs\nwant %s\n got %s", path, i+1, wantLines[i], gotLines[i])
		}
	}
	b.t.Fatalf("%s line count differs: want %d, got %d", path, len(wantLines), len(gotLines))
}
