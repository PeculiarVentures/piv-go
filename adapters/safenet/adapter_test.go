package safenet

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapteradmin "github.com/PeculiarVentures/piv-go/adapters/admin"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/internal/testtrace"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"

	"github.com/PeculiarVentures/piv-go/emulator"
)

func TestMirrorObjectTag(t *testing.T) {
	tests := []struct {
		slot piv.Slot
		want uint
	}{
		{slot: piv.SlotAuthentication, want: safeNetMirrorTagsBySlot[piv.SlotAuthentication]},
		{slot: piv.SlotSignature, want: safeNetMirrorTagsBySlot[piv.SlotSignature]},
		{slot: piv.SlotKeyManagement, want: safeNetMirrorTagsBySlot[piv.SlotKeyManagement]},
		{slot: piv.SlotCardAuth, want: safeNetMirrorTagsBySlot[piv.SlotCardAuth]},
	}

	for _, test := range tests {
		got, err := mirrorObjectTag(test.slot)
		if err != nil {
			t.Fatalf("privateObjectTag(%s) returned error: %v", test.slot, err)
		}
		if got != test.want {
			t.Fatalf("privateObjectTag(%s) = 0x%X, want 0x%X", test.slot, got, test.want)
		}
	}
}

func TestGenerationObjectTag(t *testing.T) {
	tests := []struct {
		slot piv.Slot
		want uint
	}{
		{slot: piv.SlotAuthentication, want: safeNetGenerationTagsBySlot[piv.SlotAuthentication]},
		{slot: piv.SlotSignature, want: safeNetGenerationTagsBySlot[piv.SlotSignature]},
		{slot: piv.SlotKeyManagement, want: safeNetGenerationTagsBySlot[piv.SlotKeyManagement]},
		{slot: piv.SlotCardAuth, want: safeNetGenerationTagsBySlot[piv.SlotCardAuth]},
	}

	for _, test := range tests {
		got, err := generationObjectTag(test.slot)
		if err != nil {
			t.Fatalf("generationObjectTag(%s) returned error: %v", test.slot, err)
		}
		if got != test.want {
			t.Fatalf("generationObjectTag(%s) = 0x%X, want 0x%X", test.slot, got, test.want)
		}
	}
}

func TestMatchReader(t *testing.T) {
	adapter := NewAdapter()
	if !adapter.MatchReader("SafeNet eToken Fusion") {
		t.Fatal("expected SafeNet reader to match adapter")
	}
	if !adapter.MatchReader("eToken 5110") {
		t.Fatal("expected eToken reader to match adapter")
	}
	if adapter.MatchReader("Yubico YubiKey OTP+FIDO+CCID") {
		t.Fatal("expected non-SafeNet reader not to match adapter")
	}
}

func TestSafeNetAdapterManagementKeyStatusFromTLV(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xA4, nil)

	inner := append(iso7816.EncodeTLV(0x9A, []byte{0x10}), iso7816.EncodeTLV(0x9B, []byte{0x05})...)
	response := iso7816.EncodeTLV(0xE2, iso7816.EncodeTLV(0xA0, inner))
	mock.SetSuccessResponse(0xCB, response)

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "SafeNet eToken Fusion"}
	adpt := NewAdapter()

	status, err := adapteradmin.ReadManagementKeyStatus(adapters.NewRuntime(session, adpt))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if status.MaxRetries != 16 || status.RetriesLeft != 5 {
		t.Fatalf("wrong MGM status: %+v", status)
	}
}

func TestDescribeSlotFallsBackToMirrorCertificate(t *testing.T) {
	certificateDER := mustCreateSafeNetTestCertificate(t)
	publicKeyObject := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, internalutil.MustEncodeUncompressedPoint(elliptic.P256(), elliptic.P256().Params().Gx, elliptic.P256().Params().Gy))))
	mirrorCertificateObject := buildCertificateObject(certificateDER)

	mock := emulator.NewCard()
	mock.EnqueueResponse(0xCB, publicKeyObject, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, mirrorCertificateObject, uint16(iso7816.SwSuccess))

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "SafeNet eToken Fusion"}
	description, err := NewAdapter().DescribeSlot(session, piv.SlotAuthentication)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if description.KeyMetadataObservation != adapters.KeyMetadataUnobserved || description.KeyState != adapters.SlotStateUnknown || description.KeyUnknownReason != adapters.KeyUnknownReasonUnobservable || description.KeyAlgorithm != "eccp256" || description.PublicKeySource != adapters.PublicKeySourceStoredTemplate {
		t.Fatalf("unexpected key description: %+v", description)
	}
	if !description.CertPresent || description.CertLabel != "CN=SafeNet Slot" {
		t.Fatalf("unexpected certificate description: %+v", description)
	}
}

func TestDescribeSlotReadsStandardAndMirrorOnceEach(t *testing.T) {
	certificateDER := mustCreateSafeNetTestCertificate(t)
	standardTag, _ := piv.ObjectIDForSlot(piv.SlotAuthentication)
	mirrorTag, _ := mirrorObjectTag(piv.SlotAuthentication)
	standardQuery := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(standardTag))
	mirrorQuery := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(mirrorTag))
	reads := map[uint]int{}
	card := emulator.NewCard()
	card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		command, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		switch {
		case bytes.Equal(command.Data, standardQuery):
			reads[standardTag]++
			return emulator.BuildResponse(nil, uint16(iso7816.SwFileNotFound)), nil
		case bytes.Equal(command.Data, mirrorQuery):
			reads[mirrorTag]++
			return emulator.BuildSuccessResponse(buildCertificateObject(certificateDER)), nil
		default:
			return emulator.BuildResponse(nil, uint16(iso7816.SwReferencedDataNotFound)), nil
		}
	})
	session := &adapters.Session{Client: piv.NewClient(card), ReaderName: "SafeNet eToken Fusion"}
	d, err := NewAdapter().DescribeSlot(session, piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	if d.KeyState != adapters.SlotStateUnknown || d.KeyUnknownReason != adapters.KeyUnknownReasonUnobservable || d.CertState != adapters.SlotStatePresent || d.PublicKey == nil || d.PublicKeySource != adapters.PublicKeySourceCertificate {
		t.Fatalf("certificate-only mirror must not prove private key: %+v", d)
	}
	if reads[standardTag] != 1 || reads[mirrorTag] != 1 {
		t.Fatalf("GET DATA reads = %v, want one per physical object", reads)
	}
}

func TestDescribeSlotMirrorTemplateOverridesCertificateWithoutProvingPrivateKey(t *testing.T) {
	card := emulator.NewCard()
	card.EnqueueResponse(0xCB, buildCertificateObject(mustCreateSafeNetTestCertificate(t)), iso7816.SwSuccess)
	point := internalutil.MustEncodeUncompressedPoint(elliptic.P256(), elliptic.P256().Params().Gx, elliptic.P256().Params().Gy)
	card.EnqueueResponse(0xCB, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point))), iso7816.SwSuccess)
	d, err := NewAdapter().DescribeSlot(&adapters.Session{Client: piv.NewClient(card)}, piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	if d.KeyState != adapters.SlotStateUnknown || d.KeyUnknownReason != adapters.KeyUnknownReasonUnobservable || d.PublicKeySource != adapters.PublicKeySourceStoredTemplate || d.CertState != adapters.SlotStatePresent {
		t.Fatalf("mirror template must retain provenance without private-key proof: %+v", d)
	}
	key := d.PublicKey.(*ecdsa.PublicKey)
	if key.X.Cmp(elliptic.P256().Params().Gx) != 0 || key.Y.Cmp(elliptic.P256().Params().Gy) != 0 {
		t.Fatal("mirror template must take precedence over standard certificate key")
	}
}

func TestDescribeSlotMirrorKeyDoesNotHideStandardReadError(t *testing.T) {
	card := emulator.NewCard()
	card.EnqueueResponse(0xCB, nil, iso7816.SwSecurityNotSatisfied)
	point := internalutil.MustEncodeUncompressedPoint(elliptic.P256(), elliptic.P256().Params().Gx, elliptic.P256().Params().Gy)
	card.EnqueueResponse(0xCB, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point))), iso7816.SwSuccess)
	d, err := NewAdapter().DescribeSlot(&adapters.Session{Client: piv.NewClient(card)}, piv.SlotAuthentication)
	if err != nil {
		t.Fatal(err)
	}
	if d.KeyState != adapters.SlotStateError || !iso7816.IsStatus(d.KeyError, iso7816.SwSecurityNotSatisfied) || d.PublicKeySource != adapters.PublicKeySourceStoredTemplate || d.PublicKey == nil {
		t.Fatalf("read error must survive alongside mirror public material: %+v", d)
	}
}

// Public storage absence leaves private-key presence unobservable, while an
// APDU failure remains an error rather than a permanent capability limitation.
func TestDescribeSlotDistinguishesBlindSlotsFromReadErrors(t *testing.T) {
	for _, tc := range []struct {
		name          string
		standardSW    uint16
		wantKeyState  adapters.SlotState
		wantCertState adapters.SlotState
		wantReason    adapters.KeyUnknownReason
		wantError     bool
	}{
		{"both objects absent", uint16(iso7816.SwFileNotFound), adapters.SlotStateUnknown, adapters.SlotStateAbsent, adapters.KeyUnknownReasonUnobservable, false},
		{"standard read fails", uint16(iso7816.SwUnknown), adapters.SlotStateError, adapters.SlotStateError, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.EnqueueResponse(0xCB, nil, tc.standardSW)
			card.EnqueueResponse(0xCB, nil, uint16(iso7816.SwFileNotFound))
			session := &adapters.Session{Client: piv.NewClient(card), ReaderName: "SafeNet eToken Fusion"}
			d, err := NewAdapter().DescribeSlot(session, piv.SlotAuthentication)
			if err != nil {
				t.Fatal(err)
			}
			if d.KeyState != tc.wantKeyState || d.CertState != tc.wantCertState || d.KeyUnknownReason != tc.wantReason || (d.KeyError != nil) != tc.wantError {
				t.Fatalf("slot description = %+v, want key=%s cert=%s reason=%s error=%v", d, tc.wantKeyState, tc.wantCertState, tc.wantReason, tc.wantError)
			}
			if len(card.TransmittedCommands) != 2 {
				t.Fatalf("GET DATA count = %d, want one standard and one mirror read", len(card.TransmittedCommands))
			}
		})
	}
}

func TestSafeNetAdapterReadCertificatePrefersStandardObject(t *testing.T) {
	certificateDER := mustCreateSafeNetTestCertificate(t)
	standardCertificateObject := buildCertificateObject(certificateDER)

	mock := emulator.NewCard()
	mock.EnqueueResponse(0xCB, standardCertificateObject, uint16(iso7816.SwSuccess))

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "SafeNet eToken Fusion"}
	certData, err := NewAdapter().ReadCertificate(session, piv.SlotAuthentication)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(certData, certificateDER) {
		t.Fatalf("unexpected certificate data: got %X, want %X", certData, certificateDER)
	}
}

func TestSafeNetAdapterSerialNumberUsesVendorGetData(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xA4, nil)
	mock.SetSuccessResponse(0xCA, []byte{0x01, 0x04, 0x08, '5', '4', '8', 'T', 'P', 'K', '7', '3'})

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "SafeNet eToken Fusion"}
	serial, err := NewAdapter().SerialNumber(session)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(serial, []byte("548TPK73")) {
		t.Fatalf("unexpected serial: %X", serial)
	}

	testtrace.RequireMatchFile(t, "testdata/serial_number_apdu_trace.txt", mock.APDULog())
}

func TestSafeNetAdapterTokenLabelUsesVendorGetData(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xA4, nil)
	mock.SetSuccessResponse(0xCB, []byte("eToken Fusion NFC PIV"))
	mock.SetSuccessResponse(0xA4, nil)
	mock.SetSuccessResponse(0xCA, []byte{0x01, 0x04, 0x08, '5', '4', '8', 'T', 'P', 'K', '7', '3'})

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "SafeNet eToken Fusion"}
	label, err := NewAdapter().Label(session)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if label != "IDPrime PIV #548TPK73" {
		t.Fatalf("unexpected token label: %q", label)
	}

	testtrace.RequireMatchFile(t, "testdata/token_label_apdu_trace.txt", mock.APDULog())
}

func TestSafeNetIdentityReadsSerialOnce(t *testing.T) {
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	card.SetSuccessResponse(0xCB, []byte("eToken Fusion NFC PIV"))
	card.SetSuccessResponse(0xCA, []byte{0x01, 0x04, 0x08, '5', '4', '8', 'T', 'P', 'K', '7', '3'})
	session := &adapters.Session{Client: piv.NewClient(card), ReaderName: "SafeNet eToken Fusion"}
	identity, err := adapters.ReadTokenIdentityWithSession(session, NewAdapter())
	if err != nil {
		t.Fatal(err)
	}
	if identity.Label != "IDPrime PIV #548TPK73" || !bytes.Equal(identity.SerialNumber, []byte("548TPK73")) {
		t.Fatalf("unexpected identity: %+v", identity)
	}
	count := 0
	for _, command := range card.TransmittedCommands {
		if command[1] == 0xCA {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("vendor serial calls = %d, want 1", count)
	}
}

func TestSafeNetIdentityPreservesSerialWhenLabelFails(t *testing.T) {
	card := emulator.NewCard()
	card.SetSuccessResponse(0xA4, nil)
	card.SetResponse(0xCB, nil, uint16(iso7816.SwWrongData))
	card.SetSuccessResponse(0xCA, []byte{0x01, 0x04, 0x08, '5', '4', '8', 'T', 'P', 'K', '7', '3'})
	session := &adapters.Session{Client: piv.NewClient(card), ReaderName: "SafeNet eToken Fusion"}
	identity, err := adapters.ReadTokenIdentityWithSession(session, NewAdapter())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(identity.SerialNumber, []byte("548TPK73")) || identity.SerialError != nil || identity.Label != "" || identity.LabelError == nil {
		t.Fatalf("serial must survive label failure: %+v", identity)
	}
}

func TestSafeNetSerialRejectsVendorSelectStatus(t *testing.T) {
	card := emulator.NewCard()
	card.SetResponse(0xA4, nil, uint16(iso7816.SwFileNotFound))
	card.SetSuccessResponse(0xCA, []byte{0x01, 0x04, 0x01, '7'})
	session := &adapters.Session{Client: piv.NewClient(card), ReaderName: "SafeNet eToken Fusion"}
	if _, err := NewAdapter().SerialNumber(session); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
		t.Fatalf("expected vendor select failure, got %v", err)
	}
	if len(card.TransmittedCommands) != 1 {
		t.Fatalf("serial read must stop after failed select, got %d APDUs", len(card.TransmittedCommands))
	}
}

func TestSafeNetAdapterTokenLabelParsesNestedVendorResponse(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xA4, nil)
	mock.SetSuccessResponse(0xCB, []byte{
		0x53, 0x3e, 0xff, 0xff, 0x00, 0x06, 0x04, 0x00, 0x01, 0xae, 0xdc,
		0x80, 0x00, 0x11, 0x01, 0x15,
		'T', 'o', 'k', 'e', 'n', ' ', 'F', 'u', 's', 'i', 'o', 'n', ' ', 'N', 'F', 'C', ' ', 'P', 'I', 'V',
		0x80, 0x00, 0x11, 0x02, 0x0d,
		'F', 'U', 'S', 'C', 'N', 'P', 'I', 'V', '4', '0', 'F', '2', '1',
		0x80, 0x00, 0x11, 0x59, 0x04,
		'G', '3', '2', '2',
	})
	mock.SetSuccessResponse(0xA4, nil)
	mock.SetSuccessResponse(0xCA, []byte{0x01, 0x04, 0x08, '5', '4', '8', 'T', 'P', 'K', '7', '3'})

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "SafeNet eToken Fusion"}
	label, err := NewAdapter().Label(session)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if label != "IDPrime PIV #548TPK73" {
		t.Fatalf("unexpected token label: %q", label)
	}
}

func TestSafeNetAdapterReadPublicKeyUsesCertificateObjectFallback(t *testing.T) {
	certificateDER := mustCreateSafeNetTestCertificate(t)
	standardCertificateObject := buildCertificateObject(certificateDER)

	mock := emulator.NewCard()
	mock.EnqueueResponse(0xCB, standardCertificateObject, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, standardCertificateObject, uint16(iso7816.SwSuccess))

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "SafeNet eToken Fusion"}
	publicKey, err := NewAdapter().ReadPublicKey(session, piv.SlotAuthentication)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cert, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	if !publicKeysEqual(publicKey, cert.PublicKey) {
		t.Fatalf("unexpected public key returned")
	}
}

func TestSafeNetAdapterReadPublicKeyUsesMirrorCertificateFallback(t *testing.T) {
	certificateDER := mustCreateSafeNetTestCertificate(t)
	mirrorCertificateObject := buildCertificateObject(certificateDER)

	mock := emulator.NewCard()
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwFileNotFound))
	mock.EnqueueResponse(0xCB, mirrorCertificateObject, uint16(iso7816.SwSuccess))

	session := &adapters.Session{Client: piv.NewClient(mock), ReaderName: "SafeNet eToken Fusion"}
	publicKey, err := NewAdapter().ReadPublicKey(session, piv.SlotAuthentication)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cert, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	if !publicKeysEqual(publicKey, cert.PublicKey) {
		t.Fatalf("unexpected public key returned")
	}
}

func TestSafeNetAdapterPutCertificatePreservesMirrorPublicKey(t *testing.T) {
	cert := mustCreateSafeNetTestCertificate(t)
	parsed, err := x509.ParseCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	point, err := parsed.PublicKey.(*ecdsa.PublicKey).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	publicKeyObject := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
	challenge := []byte{0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}
	challengeResp := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, challenge))

	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xA4, nil)
	mock.EnqueueResponse(0x87, challengeResp, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0x87, nil, uint16(iso7816.SwSuccess))
	mock.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		tag, err := dataTagFromGetDataCommand(raw)
		if err != nil {
			return nil, err
		}
		if tag == 0xFFF305 {
			return emulator.BuildSuccessResponse(publicKeyObject), nil
		}
		return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
	})
	mock.SetSuccessResponse(0xDB, nil)

	session := &adapters.Session{
		Client:              piv.NewClient(mock),
		ReaderName:          "SafeNet eToken Fusion",
		ManagementAlgorithm: piv.AlgAES128,
		ManagementKey:       defaultManagementKey,
	}

	if err := NewAdapter().PutCertificate(session, piv.SlotAuthentication, cert); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var seenStandardSlot bool
	for _, command := range mock.TransmittedCommands {
		if len(command) > 10 && command[1] == 0xDB && bytes.Equal(command[5:10], []byte{0x5C, 0x03, 0x5F, 0xC1, 0x05}) {
			seenStandardSlot = true
			break
		}
	}
	if !seenStandardSlot {
		t.Fatal("expected PUT DATA to standard slot object 5FC105")
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	switch ak := a.(type) {
	case *ecdsa.PublicKey:
		bk, ok := b.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		return ak.X.Cmp(bk.X) == 0 && ak.Y.Cmp(bk.Y) == 0 && ak.Curve.Params().BitSize == bk.Curve.Params().BitSize
	case *rsa.PublicKey:
		bk, ok := b.(*rsa.PublicKey)
		if !ok {
			return false
		}
		return ak.N.Cmp(bk.N) == 0 && ak.E == bk.E
	default:
		return false
	}
}

func TestChangeManagementKeyWritesAdminObject(t *testing.T) {
	challenge := []byte{0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}
	challengeResp := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, challenge))

	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xA4, nil)
	mock.EnqueueResponse(0xCB, []byte{0x76, 0x34, 0x2E, 0x30, 0x30}, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, []byte{0x01}, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, []byte{0x02}, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0x87, challengeResp, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0x87, nil, uint16(iso7816.SwSuccess))
	mock.SetSuccessResponse(0xDB, nil)
	mock.EnqueueResponse(0x87, challengeResp, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0x87, nil, uint16(iso7816.SwSuccess))

	session := &adapters.Session{
		Client:              piv.NewClient(mock),
		ManagementAlgorithm: piv.AlgAES128,
		ManagementKey:       []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
	}
	newKey := []byte{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01}

	if err := NewAdapter().ChangeManagementKey(session, piv.AlgAES128, newKey); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var putData []byte
	for _, command := range mock.TransmittedCommands {
		if len(command) > 1 && command[1] == 0xDB {
			putData = command
			break
		}
	}
	if putData == nil {
		t.Fatal("expected PUT DATA command")
	}
	wantPrefix := []byte{0x00, 0xDB, 0x3F, 0xFF, 0x1D, 0x5C, 0x03, 0xFF, 0x84, 0x0B, 0x7F, 0x4A, 0x15, 0x80, 0x01, piv.AlgAES128, 0x90, 0x10}
	if !bytes.Equal(putData[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("unexpected PUT DATA prefix: %X", putData)
	}
	if !bytes.Equal(putData[len(wantPrefix):len(wantPrefix)+len(newKey)], newKey) {
		t.Fatalf("unexpected management key payload: %X", putData)
	}
	if !bytes.Equal(session.ManagementKey, newKey) || session.ManagementAlgorithm != piv.AlgAES128 {
		t.Fatalf("session was not updated: %+v", session)
	}
}

func TestFinalizeGenerateKeyStoresAndVerifiesMirrorObject(t *testing.T) {
	publicKey := &ecdsa.PublicKey{Curve: elliptic.P256(), X: elliptic.P256().Params().Gx, Y: elliptic.P256().Params().Gy}
	obj, err := encodePublicObject(piv.AlgECCP256, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xDB, nil)
	mock.EnqueueResponse(0xCB, []byte{0x8A, 1, 5, 0x80, 1, piv.AlgECCP256, 0x9D, 1, 0x55}, iso7816.SwSuccess)
	mock.EnqueueResponse(0xCB, obj, iso7816.SwSuccess)
	if err := NewAdapter().FinalizeGenerateKey(&adapters.Session{Client: piv.NewClient(mock)}, piv.SlotSignature, piv.AlgECCP256, publicKey); err != nil {
		t.Fatal(err)
	}
	if len(mock.TransmittedCommands) != 3 {
		t.Fatalf("expected three commands, got %d", len(mock.TransmittedCommands))
	}
	read, err := iso7816.ParseCommand(mock.TransmittedCommands[2])
	if err != nil {
		t.Fatal(err)
	}
	if read.Ins != 0xCB || !bytes.Equal(read.Data, []byte{0x5C, 3, 0xFF, 0xF3, 0x0A}) {
		t.Fatalf("finalization must verify the new mirror: %X", read.Data)
	}
}

func TestFinalizeGenerateKeyReportsPartialFailure(t *testing.T) {
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: elliptic.P256().Params().Gx, Y: elliptic.P256().Params().Gy}
	mock := emulator.NewCard()
	mock.SetResponse(0xDB, nil, iso7816.SwSecurityNotSatisfied)
	err := NewAdapter().FinalizeGenerateKey(&adapters.Session{Client: piv.NewClient(mock)}, piv.SlotSignature, piv.AlgECCP256, key)
	var partial *adapters.SlotMutationError
	if !errors.As(err, &partial) || !partial.PrivateKeyMayHaveChanged || !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("expected partial persistence failure: %v", err)
	}
}

func TestPrepareGenerateKeyClassifiesClearFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		writes []uint16
		stage  string
	}{
		{name: "first write rejected", writes: []uint16{iso7816.SwSecurityNotSatisfied}},
		{name: "standard clear rejected after mirror cleared", writes: []uint16{iso7816.SwSuccess, iso7816.SwSecurityNotSatisfied}, stage: "clear previous certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.SetSuccessResponse(0xCB, nil)
			enqueueManagementAuthenticate(card)
			for _, status := range tc.writes {
				card.EnqueueResponse(0xDB, nil, status)
			}
			session := adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			_, err := NewAdapter().GenerateKey(session, piv.SlotSignature, piv.AlgRSA2048, 0, 0)
			var partial *adapters.SlotMutationError
			if !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("error = %v, want denied clear", err)
			}
			if errors.As(err, &partial) != (tc.stage != "") || partial != nil && (partial.PrivateKeyMayHaveChanged || partial.Stage != tc.stage) {
				t.Fatalf("unexpected partial mutation detail: %v", err)
			}
			for _, command := range card.TransmittedCommands {
				if command[1] == 0x47 {
					t.Fatal("failed preparation reached the generate command")
				}
			}
		})
	}
}

func TestPrepareGenerateKeyLoadsCurveParameters(t *testing.T) {
	for _, tc := range []struct {
		algorithm  byte
		parameters []iso7816.TLV
	}{
		{piv.AlgECCP256, internalutil.SafeNetP256Parameters()},
		{piv.AlgECCP384, internalutil.SafeNetP384Parameters()},
		{piv.AlgRSA2048, nil},
	} {
		card := emulator.NewCard()
		card.SetSuccessResponse(0xA4, nil)
		card.SetSuccessResponse(0xCB, nil)
		card.SetSuccessResponse(0xDB, nil)
		enqueueManagementAuthenticate(card)
		session := adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
		if err := NewAdapter().PrepareGenerateKey(session, piv.SlotAuthentication, tc.algorithm); err != nil {
			t.Fatalf("algorithm %02X: %v", tc.algorithm, err)
		}
		var writes [][]byte
		for _, raw := range card.TransmittedCommands {
			if raw[1] == 0xDB {
				cmd, err := iso7816.ParseCommand(raw)
				if err != nil {
					t.Fatal(err)
				}
				writes = append(writes, cmd.Data)
			}
		}
		if len(writes) != len(tc.parameters)+2 {
			t.Fatalf("algorithm %02X: %d writes, want %d parameters and two clears", tc.algorithm, len(writes), len(tc.parameters))
		}
		for i, parameter := range tc.parameters {
			fields := append([]byte{0x80, 1, tc.algorithm}, iso7816.EncodeTLV(parameter.Tag, parameter.Value)...)
			want := append([]byte{0x5C, 3, 0xFF, 0x90, 0x0A}, iso7816.EncodeTLV(0x7F49, fields)...)
			if !bytes.Equal(writes[i], want) {
				t.Fatalf("algorithm %02X parameter %d = %X, want %X", tc.algorithm, i, writes[i], want)
			}
		}
	}
}

func TestGenerateKeyEmulationProducesTraceAlignedAPDULog(t *testing.T) {
	mock := NewGenerateKeyEmulatorCard(piv.SlotAuthentication)

	client := piv.NewClient(mock)
	session := &adapters.Session{
		Client:        client,
		ReaderName:    "SafeNet eToken Fusion",
		ManagementKey: []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08},
	}

	adapter := NewAdapter()
	if _, err := adapter.GenerateKey(session, piv.SlotAuthentication, piv.AlgECCP256, 0, 0); err != nil {
		t.Fatalf("generate managed key: %v", err)
	}

	normalizedLog := testtrace.RequireMatchFile(t, "testdata/managed_generate_key_ecc_p256_9a_apdu_trace.txt", mock.APDULog())
	if len(normalizedLog) == 0 {
		t.Fatal("expected normalized APDU trace")
	}
}

func TestResetSlotClearsMirrorBeforePrivateState(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	generation, _ := generationObjectTag(slot)
	oldKey := &ecdsa.PublicKey{Curve: elliptic.P256(), X: elliptic.P256().Params().Gx, Y: elliptic.P256().Params().Gy}
	oldMirror, err := encodePublicObject(piv.AlgECCP256, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	rejected := iso7816.StatusError(iso7816.SwSecurityNotSatisfied)
	lost := errors.New("lost reset response")
	writes := []struct {
		tag  uint
		data []byte
	}{
		{mirror, []byte{0x53, 0}},
		{generation, []byte{0x7F, 0x48, 0}},
		{generation, []byte{0x7F, 0x49, 0}},
	}
	for _, tc := range []struct {
		name                  string
		failAt                int
		cause                 error
		stage                 string
		keyMayHaveChanged     bool
		oldPrivate, oldMirror bool
	}{
		{"success", -1, nil, "", false, false, false},
		{"mirror rejected", 0, rejected, "", false, true, true},
		{"mirror response lost", 0, lost, "clear mirror public object", false, true, false},
		{"private write rejected", 1, rejected, "clear private key", false, true, false},
		{"private response lost", 1, lost, "clear private key", true, false, false},
		{"generation public write rejected", 2, rejected, "clear generation public object", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			enqueueManagementAuthenticate(card)
			adminSelected := false
			card.RegisterPrefixHandler([]byte{0x01, 0xA4}, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				adminSelected = true
				return emulator.BuildSuccessResponse(nil), nil
			})
			mirrorData, privatePresent := oldMirror, true
			card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
				if raw[0] == 0x81 {
					return emulator.BuildSuccessResponse([]byte{0x76, '4', '.', '0', '0'}), nil
				}
				tag, err := dataTagFromGetDataCommand(raw)
				if err != nil {
					return nil, err
				}
				switch tag {
				case standard:
					return emulator.BuildResponse(nil, iso7816.SwFileNotFound), nil
				case mirror:
					return emulator.BuildSuccessResponse(mirrorData), nil
				default:
					t.Fatalf("unexpected GET DATA tag %X", tag)
					return nil, nil
				}
			})
			seen := 0
			card.RegisterINSHandler(0xDB, func(card *emulator.Card, raw []byte) ([]byte, error) {
				index := seen
				seen++
				tag, data, err := decodeSafeNetPutDataCommand(raw)
				if !card.InTransaction || !adminSelected || err != nil || index >= len(writes) || tag != writes[index].tag || !bytes.Equal(data, writes[index].data) {
					t.Fatalf("unexpected reset write %X, error %v", raw, err)
				}
				if index == tc.failAt && tc.cause == rejected {
					return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil
				}
				switch index {
				case 0:
					mirrorData = data
				case 1:
					privatePresent = false
				}
				if index == tc.failAt {
					return nil, tc.cause
				}
				return emulator.BuildSuccessResponse(nil), nil
			})
			session := adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			adapter := NewAdapter()
			err := adapter.ResetSlot(session, slot)
			wantWrites := len(writes)
			if tc.failAt >= 0 {
				wantWrites = tc.failAt + 1
			}
			if !errors.Is(err, tc.cause) || seen != wantWrites || privatePresent != tc.oldPrivate {
				t.Fatalf("reset error=%v, writes=%d, private key present=%t", err, seen, privatePresent)
			}
			var partial *adapters.SlotMutationError
			if errors.As(err, &partial) != (tc.stage != "") || partial != nil &&
				(partial.Operation != "reset slot" || partial.Stage != tc.stage || partial.PrivateKeyMayHaveChanged != tc.keyMayHaveChanged) {
				t.Fatalf("incorrect partial reset: %v", err)
			}
			reconnected := adapters.NewSession(piv.NewClient(card))
			got, err := adapter.ReadPublicKey(reconnected, slot)
			if tc.oldMirror {
				if err != nil || !piv.PublicKeysEqual(got, oldKey) {
					t.Fatalf("definitively rejected mirror write changed the old public key: %v", err)
				}
			} else if got != nil || !errors.Is(err, piv.ErrPublicKeyNotFound) {
				t.Fatalf("reset left stale public evidence after reconnect: key=%v, error=%v", got, err)
			}
		})
	}
}

func TestResetSlotRefusesUnreadableStandardObject(t *testing.T) {
	const slot = piv.SlotAuthentication
	disconnected := errors.New("standard object read lost")
	for _, tc := range []struct {
		name string
		data []byte
		sw   uint16
		err  error
		want error
	}{
		{"malformed public object", []byte{0x53, 0x01, 0x70}, iso7816.SwSuccess, nil, piv.ErrMalformedPublicObject},
		{"authorization failure", nil, iso7816.SwSecurityNotSatisfied, nil, iso7816.StatusError(iso7816.SwSecurityNotSatisfied)},
		{"transport failure", nil, 0, disconnected, disconnected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.RegisterINSHandler(0xCB, func(card *emulator.Card, raw []byte) ([]byte, error) {
				if !card.InTransaction {
					t.Errorf("standard object inspection ran outside the transaction: %X", raw)
				}
				if tc.err != nil {
					return nil, tc.err
				}
				return emulator.BuildResponse(tc.data, tc.sw), nil
			})
			session := adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			if err := NewAdapter().ResetSlot(session, slot); !errors.Is(err, tc.want) {
				t.Fatalf("reset = %v; want %v", err, tc.want)
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}

func newResetTokenTestSession() (*emulator.Card, *adapters.Session) {
	return newResetTokenTestSessionWithMirrors(0xFFF305, 0xFFF30A)
}

func newResetTokenTestSessionWithMirrors(mirrors ...uint) (*emulator.Card, *adapters.Session) {
	challenge := []byte{0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}
	challengeResp := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, challenge))

	mock := emulator.NewCard()
	mock.EnqueueResponse(0x87, challengeResp, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0x87, nil, uint16(iso7816.SwSuccess))
	mock.SetSuccessResponse(0xA4, nil)
	mock.SetSuccessResponse(0x20, nil)
	mock.EnqueueResponse(0xCB, []byte{0x76, 0x34, 0x2E, 0x30, 0x30}, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, []byte{0xFF, 0x90, 0x0A, 0xFF, 0x90, 0x0C}, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	var mirrorList []byte
	for _, tag := range mirrors {
		mirrorList = append(mirrorList, iso7816.EncodeTag(tag)...)
	}
	mock.EnqueueResponse(0xCB, mirrorList, uint16(iso7816.SwSuccess))
	for range mirrors {
		mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	}
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, []byte{0x76, 0x34, 0x2E, 0x30, 0x30}, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0xCB, nil, uint16(iso7816.SwSuccess))
	mock.SetSuccessResponse(0xDB, nil)
	mock.SetSuccessResponse(0x2C, nil)
	mock.SetSuccessResponse(0x24, nil)
	mock.EnqueueResponse(0x87, challengeResp, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0x87, nil, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0x87, challengeResp, uint16(iso7816.SwSuccess))
	mock.EnqueueResponse(0x87, nil, uint16(iso7816.SwSuccess))

	session := &adapters.Session{
		Client:              piv.NewClient(mock),
		ReaderName:          "SafeNet eToken Fusion",
		ManagementAlgorithm: piv.AlgAES128,
		ManagementKey:       []byte{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01},
	}
	return mock, session
}

func TestResetTokenClearsVendorObjectsAndRestoresDefaultManagementKey(t *testing.T) {
	mock, session := newResetTokenTestSession()

	if err := adapteradmin.ResetToken(adapters.NewRuntime(session, NewAdapter()), adapters.ResetTokenParams{PUK: defaultPUK}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, command := range mock.TransmittedCommands {
		if len(command) > 1 && (command[1] == 0xFB || (command[1] == 0x20 && len(command) > 5)) {
			t.Fatalf("SafeNet reset must not use YubiKey RESET or PIN-blocking flow: %X", command)
		}
	}
	putData := make(map[uint][][]byte)
	// The card's DF35 and DF34 responses omit both Card Authentication tags.
	wantCardAuthWrites := []struct {
		tag   uint
		value []byte
	}{
		{0xFF900E, iso7816.EncodeTLV(0x7F48, nil)},
		{0xFF900E, iso7816.EncodeTLV(0x7F49, nil)},
		{0xFFF301, iso7816.EncodeTLV(0x53, nil)},
	}
	putDataCount := 0
	for _, command := range mock.TransmittedCommands {
		if len(command) < 9 || command[1] != 0xDB {
			continue
		}
		tag, value, err := decodeSafeNetPutDataCommand(command)
		if err != nil {
			t.Fatalf("decode PUT DATA command: %v", err)
		}
		if putDataCount < len(wantCardAuthWrites) {
			want := wantCardAuthWrites[putDataCount]
			if tag != want.tag || !bytes.Equal(value, want.value) {
				t.Fatalf("PUT DATA %d = %06X/%X, want %06X/%X", putDataCount+1, tag, value, want.tag, want.value)
			}
		}
		putDataCount++
		putData[tag] = append(putData[tag], value)
	}

	wantDBCommands := len(wantCardAuthWrites) + 6 + len(piv.KnownObjects()) + 1
	if putDataCount != wantDBCommands {
		t.Fatalf("expected %d PUT DATA commands, got %d", wantDBCommands, putDataCount)
	}

	if got := putData[0xFFF305]; len(got) != 1 || !bytes.Equal(got[0], iso7816.EncodeTLV(0x53, nil)) {
		t.Fatalf("expected FFF305 to be cleared, got %X", got)
	}
	if got := putData[0xFF900A]; len(got) != 2 || !bytes.Equal(got[0], iso7816.EncodeTLV(0x7F48, nil)) || !bytes.Equal(got[1], iso7816.EncodeTLV(0x7F49, nil)) {
		t.Fatalf("expected FF900A to be cleared with 7F48 and 7F49, got %X", got)
	}
	if got := putData[piv.ObjectCHUID]; len(got) != 1 || !bytes.Equal(got[0], iso7816.EncodeTLV(0x53, nil)) {
		t.Fatalf("expected CHUID to be cleared, got %X", got)
	}
	if got := putData[piv.ObjectCertCardAuth]; len(got) != 1 || !bytes.Equal(got[0], iso7816.EncodeTLV(0x53, nil)) {
		t.Fatalf("expected the Card Authentication certificate to be cleared, got %X", got)
	}
	if got := putData[0xFF840B]; len(got) != 1 || !bytes.Equal(got[0], buildManagementKeyObject(piv.AlgAES128, defaultManagementKey)) {
		t.Fatalf("expected FF840B to restore default management key, got %X", got)
	}
	if !hasCommandPrefix(mock.TransmittedCommands, []byte{0x00, 0x2C, 0x00, 0x80}) {
		t.Fatal("expected RESET RETRY COUNTER command restoring the default PIN")
	}
	if session.ManagementAlgorithm != piv.AlgAES128 || !bytes.Equal(session.ManagementKey, defaultManagementKey) {
		t.Fatalf("session was not updated with default management key: %+v", session)
	}
}

func TestResetTokenStopsWhenCardAuthenticationClearFails(t *testing.T) {
	mock, session := newResetTokenTestSession()
	session.ReaderName = "SAFENET eToken FuSiOn 00 00"
	mock.EnqueueResponse(0xDB, nil, iso7816.SwSuccess)
	mock.EnqueueResponse(0xDB, nil, iso7816.SwSuccess)
	mock.EnqueueResponse(0xDB, nil, iso7816.SwWrongData)

	err := NewAdapter().ResetToken(session, adapters.ResetTokenParams{PUK: defaultPUK})
	if !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("expected reset to report the card's 6A80 error, got %v", err)
	}
	lastCommand := mock.TransmittedCommands[len(mock.TransmittedCommands)-1]
	if !isReadObject(lastCommand, safeNetCardAuthMirrorTag) {
		t.Fatalf("expected reset to stop on the unverified Card Authentication mirror readback, got %X", lastCommand)
	}
}

func TestResetTokenRejectsOverlongPUKBeforeCardAccess(t *testing.T) {
	mock, session := newResetTokenTestSession()

	err := NewAdapter().ResetToken(session, adapters.ResetTokenParams{PUK: "123456789"})
	if err == nil {
		t.Fatal("expected reset to reject an overlong PUK")
	}
	if len(mock.TransmittedCommands) != 0 {
		t.Fatalf("invalid PUK triggered %d card commands", len(mock.TransmittedCommands))
	}
}

func TestResetTokenSkipsDirectCardAuthenticationWritesOnOtherReaders(t *testing.T) {
	for _, readerName := range []string{"SafeNet eToken 5110", "ACS ACR122U PICC Interface", "SafeNet eToken Fusionary"} {
		t.Run(readerName, func(t *testing.T) {
			mock, session := newResetTokenTestSession()
			session.ReaderName = readerName

			if err := NewAdapter().ResetToken(session, adapters.ResetTokenParams{PUK: defaultPUK}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			for _, command := range mock.TransmittedCommands {
				if !isPutDataCommand(command) {
					continue
				}
				tag, _, err := decodeSafeNetPutDataCommand(command)
				if err != nil {
					t.Fatalf("decode PUT DATA command: %v", err)
				}
				if tag == 0xFF900E || tag == 0xFFF301 {
					t.Fatalf("unexpected Card Authentication vendor object write: %06X", tag)
				}
			}
		})
	}
}

func hasCommandPrefix(commands [][]byte, prefix []byte) bool {
	for _, command := range commands {
		if len(command) >= len(prefix) && bytes.Equal(command[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

func mustCreateSafeNetTestCertificate(t *testing.T) []byte {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "SafeNet Slot"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}

	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return certificateDER
}
