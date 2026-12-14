package safenet

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSafeNetAliasedCertificateMutation(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	key := certificate.PublicKey.(*ecdsa.PublicKey)
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	renewal := &x509.Certificate{SerialNumber: big.NewInt(2)}
	renewed, err := x509.CreateCertificate(rand.Reader, renewal, renewal, key, issuer)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	mixed := iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point))
	mixed = append(mixed, iso7816.EncodeTLV(0x70, []byte{0x01})...)
	mixed = append(mixed, iso7816.EncodeTLV(0x71, []byte{0})...)
	mixed = append(mixed, iso7816.EncodeTLV(0xFE, nil)...)
	label := "eToken Fusion NFC PIV"
	identity := iso7816.EncodeTLV(0x53, append([]byte{0x80, 0x00, 0x11, 0x01, byte(len(label))}, label...))
	for _, test := range []struct {
		name        string
		before      []byte
		certificate []byte
		writes      []uint
		recovered   bool
	}{
		{name: "identical import", before: buildCertificateObject(der), certificate: der},
		{name: "renew certificate", before: buildCertificateObject(der), certificate: renewed, writes: []uint{standard}},
		{name: "delete certificate", before: buildCertificateObject(der), writes: []uint{mirror}, recovered: true},
		{name: "delete malformed certificate", before: iso7816.EncodeTLV(0x53, mixed), writes: []uint{mirror}},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := map[uint][]byte{standard: test.before, 0x5FFF12: identity}
			var fail uint
			card, session, writes := safeNetCertificateMutationCardWithAliases(t, state, &fail, map[uint]uint{mirror: standard})
			adapter := NewAdapter()
			needed, err := adapter.CertificateChangeNeeded(session(), slot, test.certificate)
			if err != nil || needed != (len(test.writes) != 0) {
				t.Fatalf("preview: needed=%t, err=%v", needed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
			changed, err := adapter.ApplyCertificateChange(session(), slot, test.certificate)
			if err != nil || changed != needed || !slices.Equal(*writes, test.writes) {
				t.Fatalf("apply: changed=%t, writes=%X, err=%v", changed, *writes, err)
			}
			if !changed {
				requireNoSafeNetCertificateWrite(t, card)
			}
			if test.certificate == nil {
				requireSafeNetMirrorKey(t, state[standard], key, test.recovered)
			} else if !bytes.Equal(state[standard], buildCertificateObject(test.certificate)) {
				t.Fatal("certificate unavailable after successful import")
			}
			readKey, err := adapter.ReadPublicKey(session(), slot)
			if err != nil || !piv.PublicKeysEqual(readKey, key) {
				t.Fatalf("public key unavailable after reconnect: %v", err)
			}
		})
	}
}

func TestSafeNetCertificateReadbackFailureStopsFurtherWrites(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	for _, deleting := range []bool{false, true} {
		name := "install"
		if deleting {
			name = "delete"
		}
		t.Run(name, func(t *testing.T) {
			label := "eToken Fusion NFC PIV"
			identity := iso7816.EncodeTLV(0x53, append([]byte{0x80, 0x00, 0x11, 0x01, byte(len(label))}, label...))
			state := map[uint][]byte{standard: buildCertificateObject(der), 0x5FFF12: identity}
			var fail uint
			card, session, writes := safeNetCertificateMutationCardWithAliases(t, state, &fail, map[uint]uint{mirror: standard})
			certificate, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			renewal := &x509.Certificate{SerialNumber: big.NewInt(2)}
			data, err := x509.CreateCertificate(rand.Reader, renewal, renewal, certificate.PublicKey, issuer)
			if err != nil {
				t.Fatal(err)
			}
			readTag, wantWrite := mirror, standard
			if deleting {
				data, readTag, wantWrite = nil, standard, mirror
			}
			transport := &safeNetCertificateReadbackFailure{Card: card, readTag: readTag, writes: writes}
			session = func() *adapters.Session {
				return adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			}
			_, err = NewAdapter().ApplyCertificateChange(session(), slot, data)
			id := piv.OperationPutCertificate
			var expected []piv.CertificateWriteEvidence
			if deleting {
				id = piv.OperationDeleteCertificate
			} else {
				expected = []piv.CertificateWriteEvidence{{Slot: slot, Object: standard}}
			}
			result := requireSafeNetOutcome(t, err, id, "verify shared certificate object", piv.Unknown)
			if !slices.Equal(result.CertificateWrites, expected) {
				t.Fatalf("readback target evidence = %+v, want %+v", result.CertificateWrites, expected)
			}
			var partial *adapters.SlotMutationError
			if !errors.As(err, &partial) || partial.CertificateWriteAttempted != !deleting || !slices.Equal(*writes, []uint{wantWrite}) {
				t.Fatalf("readback failure: writes=%X, err=%v", *writes, err)
			}
		})
	}
}

type safeNetCertificateReadbackFailure struct {
	*emulator.Card
	readTag uint
	writes  *[]uint
}

func (c *safeNetCertificateReadbackFailure) Transmit(raw []byte) ([]byte, error) {
	if len(raw) > 1 && raw[1] == 0xCB && len(*c.writes) != 0 {
		tag, err := dataTagFromGetDataCommand(raw)
		if err != nil {
			return nil, err
		}
		if tag == c.readTag {
			return nil, errors.New("injected readback failure")
		}
	}
	return c.Card.Transmit(raw)
}

func TestSafeNetAliasedRenewalAcceptsNormalizedReadback(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	renewal := &x509.Certificate{SerialNumber: big.NewInt(2)}
	renewed, err := x509.CreateCertificate(rand.Reader, renewal, renewal, certificate.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(renewed); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	fields := iso7816.EncodeTLV(0x70, compressed.Bytes())
	fields = append(fields, iso7816.EncodeTLV(0x71, []byte{1})...)
	fields = append(fields, iso7816.EncodeTLV(0xFE, nil)...)
	label := "eToken Fusion NFC PIV"
	identity := iso7816.EncodeTLV(0x53, append([]byte{0x80, 0x00, 0x11, 0x01, byte(len(label))}, label...))
	state := map[uint][]byte{standard: buildCertificateObject(der), 0x5FFF12: identity}
	var fail uint
	card, _, writes := safeNetCertificateMutationCardWithAliases(t, state, &fail, map[uint]uint{mirror: standard})
	transport := &safeNetNormalizedMirrorReadback{Card: card, mirror: mirror, writes: writes, object: iso7816.EncodeTLV(0x53, fields)}
	session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	changed, err := NewAdapter().ApplyCertificateChange(session, slot, renewed)
	if err != nil || !changed || !slices.Equal(*writes, []uint{standard}) || !bytes.Equal(state[standard], buildCertificateObject(renewed)) {
		t.Fatalf("normalized renewal: changed=%t, writes=%X, err=%v", changed, *writes, err)
	}
}

type safeNetNormalizedMirrorReadback struct {
	*emulator.Card
	mirror uint
	writes *[]uint
	object []byte
}

func (c *safeNetNormalizedMirrorReadback) Transmit(raw []byte) ([]byte, error) {
	if len(raw) > 1 && raw[1] == 0xCB && len(*c.writes) != 0 {
		tag, err := dataTagFromGetDataCommand(raw)
		if err != nil {
			return nil, err
		}
		if tag == c.mirror {
			return emulator.BuildSuccessResponse(c.object), nil
		}
	}
	return c.Card.Transmit(raw)
}

func TestSafeNetCertificateDeletionChecksPreservedMirrorBeforeClearingStandard(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	object := buildCertificateObject(der)
	state := map[uint][]byte{standard: object, mirror: object}
	var fail uint
	card, _, _ := safeNetCertificateMutationCard(t, state, &fail)
	transport := &safeNetIgnoredObjectWrite{Card: card, query: iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(mirror))}
	session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	_, err := NewAdapter().ApplyCertificateChange(session, slot, nil)
	var partial *adapters.SlotMutationError
	if !errors.As(err, &partial) || transport.ignored != 1 || !bytes.Equal(state[standard], object) {
		t.Fatalf("ignored key preservation: ignored=%d, err=%v", transport.ignored, err)
	}
	for _, command := range card.TransmittedCommands {
		if command[1] == 0xDB {
			t.Fatal("standard certificate cleared after failed key preservation")
		}
	}
}

func TestSafeNetCertificateRenewalChecksStandardBeforeClearingMirror(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	renewal := &x509.Certificate{SerialNumber: big.NewInt(2)}
	renewed, err := x509.CreateCertificate(rand.Reader, renewal, renewal, cert.PublicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	object := buildCertificateObject(der)
	label := "eToken Fusion NFC PIV"
	identity := iso7816.EncodeTLV(0x53, append([]byte{0x80, 0x00, 0x11, 0x01, byte(len(label))}, label...))
	for _, tc := range []struct {
		name   string
		status uint16
		stage  string
	}{
		{"uncertain write", 0x6581, adapters.StageWriteCertificate},
		{"mismatched readback", 0, "verify shared certificate object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := map[uint][]byte{standard: object, 0x5FFF12: identity}
			var fail uint
			card, _, writes := safeNetCertificateMutationCardWithAliases(t, state, &fail, map[uint]uint{mirror: standard})
			transport := &safeNetIgnoredObjectWrite{Card: card, query: iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(standard)), status: tc.status}
			session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			_, err := NewAdapter().ApplyCertificateChange(session, slot, renewed)
			var partial *adapters.SlotMutationError
			if !errors.As(err, &partial) || partial.Stage != tc.stage || !partial.CertificateWriteAttempted ||
				tc.status != 0 && !iso7816.IsStatus(err, tc.status) ||
				transport.ignored != 1 || len(*writes) != 0 || !bytes.Equal(state[standard], object) {
				t.Fatalf("ignored certificate renewal: ignored=%d, writes=%X, err=%v", transport.ignored, *writes, err)
			}
		})
	}
}

type safeNetIgnoredObjectWrite struct {
	*emulator.Card
	query    []byte
	status   uint16
	ignoring bool
	ignored  int
}

func (c *safeNetIgnoredObjectWrite) Transmit(raw []byte) ([]byte, error) {
	if len(raw) > 1 && raw[1] == 0xDB {
		command, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		if c.ignoring || bytes.HasPrefix(command.Data, c.query) {
			if !c.ignoring {
				c.ignored++
			}
			c.ignoring = command.Cla&0x10 != 0
			if !c.ignoring && c.status != 0 {
				return emulator.BuildResponse(nil, c.status), nil
			}
			return emulator.BuildSuccessResponse(nil), nil
		}
	}
	return c.Card.Transmit(raw)
}

func TestSafeNetRecoveredPublicKeyReadbackPreservesProvenance(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	key := certificate.PublicKey.(*ecdsa.PublicKey)
	independent, err := encodePublicObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	object := buildCertificateObject(der)
	state := map[uint][]byte{standard: object, mirror: object}
	var fail uint
	card, _, writes := safeNetCertificateMutationCard(t, state, &fail)
	transport := &safeNetNormalizedMirrorReadback{Card: card, mirror: mirror, writes: writes, object: independent}
	session := adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
	_, err = NewAdapter().ApplyCertificateChange(session, slot, nil)
	var partial *adapters.SlotMutationError
	if !errors.As(err, &partial) || !slices.Equal(*writes, []uint{mirror}) || !bytes.Equal(state[standard], object) {
		t.Fatalf("lost recovery provenance: writes=%X, err=%v", *writes, err)
	}
}

func TestSafeNetAliasedUnknownMixedRenewalIsRefused(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	key := certificate.PublicKey.(*ecdsa.PublicKey)
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	renewal := &x509.Certificate{SerialNumber: big.NewInt(2)}
	renewed, err := x509.CreateCertificate(rand.Reader, renewal, renewal, key, issuer)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	fields := iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point))
	fields = append(fields, iso7816.EncodeTLV(0x70, der)...)
	fields = append(fields, iso7816.EncodeTLV(0x71, []byte{0})...)
	fields = append(fields, iso7816.EncodeTLV(0xFE, nil)...)
	object := iso7816.EncodeTLV(0x53, fields)
	state := map[uint][]byte{standard: object}
	var fail uint
	card, session, _ := safeNetCertificateMutationCardWithAliases(t, state, &fail, map[uint]uint{mirror: standard})
	adapter := NewAdapter()
	changed, err := adapter.ApplyCertificateChange(session(), slot, der)
	if err != nil || changed {
		t.Fatalf("identical mixed import: changed=%t, err=%v", changed, err)
	}
	needed, err := adapter.CertificateChangeNeeded(session(), slot, renewed)
	if err == nil || needed {
		t.Fatalf("unknown topology preview: needed=%t, err=%v", needed, err)
	}
	changed, err = adapter.ApplyCertificateChange(session(), slot, renewed)
	if err == nil || changed || !bytes.Equal(state[standard], object) {
		t.Fatalf("unknown topology renewal: changed=%t, err=%v", changed, err)
	}
	requireNoSafeNetCertificateWrite(t, card)
}
