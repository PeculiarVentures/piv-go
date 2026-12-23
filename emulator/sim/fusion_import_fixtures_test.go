package sim_test

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	fusionImportTag       = 0xff900d
	fusionImportMirrorTag = 0xfff30b
	fusionImportSlot      = piv.SlotKeyManagement
)

type fusionImportComponent struct {
	outer uint
	tag   uint
	value []byte
}

func (c fusionImportComponent) encode(algorithm byte) []byte {
	fields := []byte{0x80, 1, algorithm}
	return iso7816.EncodeTLV(c.outer, append(fields, iso7816.EncodeTLV(c.tag, c.value)...))
}

type fusionImportFixture struct {
	algorithm       byte
	private         crypto.PrivateKey
	public          crypto.PublicKey
	components      []fusionImportComponent
	canonicalMirror []byte
	vendorMirror    []byte
}

func newFusionECFixture(t *testing.T, algorithm byte, curve elliptic.Curve) fusionImportFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	params := curve.Params()
	width := params.BitSize / 8
	a := new(big.Int).Sub(params.P, big.NewInt(3))
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	generator := &ecdsa.PublicKey{Curve: curve, X: params.Gx, Y: params.Gy}
	basePoint, err := generator.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	components := []fusionImportComponent{
		{0x7f49, 0x81, params.P.FillBytes(make([]byte, width))},
		{0x7f49, 0x82, a.FillBytes(make([]byte, width))},
		{0x7f49, 0x83, params.B.FillBytes(make([]byte, width))},
		{0x7f49, 0x84, basePoint},
		{0x7f49, 0x85, params.N.FillBytes(make([]byte, width))},
		{0x7f49, 0x87, []byte{0, 1}},
		{0x7f49, 0x86, point},
		{0x7f48, 0x90, key.D.FillBytes(make([]byte, width))},
	}
	mirror := fusionImportMirror(iso7816.EncodeTLV(0x86, point), false)
	return fusionImportFixture{algorithm, key, &key.PublicKey, components, mirror, mirror}
}

func newFusionRSAFixture(t *testing.T, algorithm byte, bits int) fusionImportFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	p, q := key.Primes[0], key.Primes[1]
	one := big.NewInt(1)
	crt := []*big.Int{
		p, q, new(big.Int).ModInverse(q, p),
		new(big.Int).Mod(key.D, new(big.Int).Sub(p, one)),
		new(big.Int).Mod(key.D, new(big.Int).Sub(q, one)),
	}
	components := make([]fusionImportComponent, 0, 7)
	for i, value := range crt {
		components = append(components, fusionImportComponent{0x7f48, uint(0x92 + i), value.FillBytes(make([]byte, bits/16))})
	}
	exponent := big.NewInt(int64(key.E)).Bytes()
	components = append(components, fusionImportComponent{0x7f49, 0x81, key.N.Bytes()}, fusionImportComponent{0x7f49, 0x82, exponent})
	publicFields := append(iso7816.EncodeTLV(0x81, key.N.Bytes()), iso7816.EncodeTLV(0x82, exponent)...)
	return fusionImportFixture{
		algorithm, key, &key.PublicKey, components,
		fusionImportMirror(publicFields, false), fusionImportMirror(publicFields, true),
	}
}

func fusionImportMirror(publicFields []byte, shortRSALength bool) []byte {
	template := iso7816.EncodeTLV(0x7f49, publicFields)
	if shortRSALength {
		// Both RSA fixtures use 82 xx yy for the length. PKCS#11 leaves
		// the final two exponent bytes outside the declared template.
		template[4] -= 2
	}
	return iso7816.EncodeTLV(0x53, append(template, 0x71, 0x01, 0x00, 0xfe, 0x00))
}

func fusionImportSelector(tag uint) []byte {
	return []byte{0x5c, 3, byte(tag >> 16), byte(tag >> 8), byte(tag)}
}

func fusionImportPutFrames(tag uint, value []byte, withChainedLe bool) [][]byte {
	data := append(fusionImportSelector(tag), value...)
	if len(data) <= 255 {
		return [][]byte{append(append([]byte{0, 0xdb, 0x3f, 0xff, byte(len(data))}, data...), 0)}
	}
	// Every chained fixture in the captures has two frames, split at 216 bytes.
	first := append([]byte{0x10, 0xdb, 0x3f, 0xff, 216}, data[:216]...)
	if withChainedLe {
		first = append(first, 0)
	}
	last := data[216:]
	return [][]byte{first, append(append([]byte{0, 0xdb, 0x3f, 0xff, byte(len(last))}, last...), 0)}
}

func fusionImportExchange(t *testing.T, conn *sim.Conn, frame []byte, wantSW uint16, wantLength int) []byte {
	t.Helper()
	reply, err := conn.Transmit(frame)
	if err != nil {
		t.Fatalf("APDU %X transport: %v", frame[:4], err)
	}
	response, err := iso7816.ParseResponse(reply)
	if err != nil {
		t.Fatalf("APDU %X response envelope: %v", frame[:4], err)
	}
	if response.StatusWord() != wantSW || len(response.Data) != wantLength {
		t.Fatalf("APDU %X response = %04X with %d bytes, want %04X with %d bytes",
			frame[:4], response.StatusWord(), len(response.Data), wantSW, wantLength)
	}
	return response.Data
}

func fusionImportPut(t *testing.T, conn *sim.Conn, tag uint, value []byte, finalSW uint16, wantLC ...byte) {
	t.Helper()
	frames := fusionImportPutFrames(tag, value, true)
	lc := make([]byte, 0, len(frames))
	for i, frame := range frames {
		lc = append(lc, frame[4])
		status := uint16(0x9000)
		if i == len(frames)-1 {
			status = finalSW
		}
		fusionImportExchange(t, conn, frame, status, 0)
	}
	if len(wantLC) != 0 && !slices.Equal(lc, wantLC) {
		t.Fatalf("PUT DATA %06X fragment lengths %v, want %v", tag, lc, wantLC)
	}
}

func fusionImportRead(t *testing.T, conn *sim.Conn, tag uint, want []byte, continuation byte) {
	t.Helper()
	frame := append(append([]byte{0, 0xcb, 0x3f, 0xff, 5}, fusionImportSelector(tag)...), 0)
	if want == nil {
		fusionImportExchange(t, conn, frame, 0x6a80, 0)
		return
	}
	firstSW := uint16(0x9000)
	if continuation != 0 {
		firstSW = 0x6100 | uint16(continuation)
	}
	got := fusionImportExchange(t, conn, frame, firstSW, min(len(want), 256))
	if continuation != 0 {
		next := fusionImportExchange(t, conn, []byte{0, 0xc0, 0, 0, continuation}, 0x9000, int(continuation))
		got = append(got, next...)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("GET DATA %06X did not return the written bytes", tag)
	}
}

func fusionImportMetadata(t *testing.T, conn *sim.Conn, tag uint, status, algorithm, origin byte) byte {
	t.Helper()
	frame := []byte{0x81, 0xcb, 0x3f, 0xff, 5, 0x4d, 3, byte(tag >> 16), byte(tag >> 8), byte(tag), 0}
	length := 38
	if tag >= 0xff9010 {
		length = 37
	}
	response := fusionImportExchange(t, conn, frame, 0x9000, length)
	fields := assertFusionTLVTags(t, response, []uint{0xe2, 0x99, 0x9c, 0x80, 0x9d})
	descriptor := assertFusionTLVTags(t, fields[0].Value, []uint{0xa0, 0x83, 0x8a})
	if !bytes.Equal(descriptor[2].Value, []byte{status}) ||
		!bytes.Equal(fields[3].Value, []byte{algorithm}) ||
		!bytes.Equal(fields[4].Value, []byte{origin}) {
		t.Fatalf("metadata %06X 8A/80/9D = %X/%X/%X, want %02X/%02X/%02X",
			tag, descriptor[2].Value, fields[3].Value, fields[4].Value, status, algorithm, origin)
	}
	if len(descriptor[1].Value) != 1 {
		t.Fatal("generation metadata has an invalid slot reference")
	}
	return descriptor[1].Value[0]
}

func fusionImportChallenge(t *testing.T, conn *sim.Conn) []byte {
	t.Helper()
	reply := fusionImportExchange(t, conn, []byte{0, 0x87, 8, 0x9b, 4, 0x7c, 2, 0x81, 0, 0}, 0x9000, 20)
	if !bytes.Equal(reply[:4], []byte{0x7c, 0x12, 0x81, 0x10}) {
		t.Fatal("management challenge has the wrong TLV envelope")
	}
	return reply[4:]
}

func fusionImportAuthenticate(t *testing.T, conn *sim.Conn, mgm []byte) {
	t.Helper()
	block, err := aes.NewCipher(mgm)
	if err != nil {
		t.Fatal(err)
	}
	response := make([]byte, aes.BlockSize)
	block.Encrypt(response, fusionImportChallenge(t, conn))
	frame := append([]byte{0, 0x87, 8, 0x9b, 0x14, 0x7c, 0x12, 0x82, 0x10}, response...)
	fusionImportExchange(t, conn, append(frame, 0), 0x9000, 0)
}

func fusionImportMalformedAuth(t *testing.T, conn *sim.Conn) {
	t.Helper()
	fusionImportChallenge(t, conn)
	fusionImportExchange(t, conn, []byte{0, 0x87, 8, 0x9b, 4, 0x7c, 0x12, 0x82, 0, 0}, 0x6a80, 0)
}

func fusionImportSelectVendor(t *testing.T, conn *sim.Conn) {
	t.Helper()
	reply := fusionImportExchange(t, conn, []byte{0x02, 0xa4, 0x04, 0}, 0x9000, 105)
	fci := assertFusionTLVTags(t, reply, []uint{0x6f})
	fields := assertFusionTLVTags(t, fci[0].Value, []uint{0x84, 0xa5})
	proprietary := assertFusionTLVTags(t, fields[1].Value, []uint{0x73, 0x9f6e, 0x9f65})
	if len(fci[0].Value) != 103 || len(fields[0].Value) != 8 || len(fields[1].Value) != 91 ||
		len(proprietary[0].Value) != 76 || len(proprietary[1].Value) != 6 || len(proprietary[2].Value) != 1 {
		t.Fatal("vendor SELECT returned the wrong FCI field lengths")
	}
	fusionImportExchange(t, conn, []byte{0x82, 0xca, 0x01, 0x04, 0}, 0x9000, 11)
}
