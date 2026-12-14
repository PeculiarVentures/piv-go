package slots

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func testCertificate(t *testing.T) ([]byte, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "GZIP slot certificate"}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, &key.PublicKey
}

func certificateObject(payload []byte, info byte) []byte {
	fields := iso7816.EncodeTLV(0x70, payload)
	fields = append(fields, iso7816.EncodeTLV(0x71, []byte{info})...)
	return iso7816.EncodeTLV(0x53, append(fields, iso7816.EncodeTLV(0xFE, nil)...))
}

func TestDescribeCompressedCertificateUsesDecodedKeyAndDER(t *testing.T) {
	der, public := testCertificate(t)
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(der); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	d := DescribeDataObject(certificateObject(compressed.Bytes(), 1), nil)
	if d.CertState != adapters.SlotStatePresent || d.CertSource != adapters.CertificateSourceStandard || d.CertLabel != "CN=GZIP slot certificate" || !bytes.Equal(d.CertDER, der) || !bytes.Equal(d.CertRaw, compressed.Bytes()) {
		t.Fatalf("invalid certificate description: state=%s source=%s label=%q error=%v", d.CertState, d.CertSource, d.CertLabel, d.CertError)
	}
	key, err := ResolvedPublicKey(d)
	if err != nil || !piv.PublicKeysEqual(key, public) || d.KeyState != adapters.SlotStateUnknown || d.ManagedKeyState != adapters.SlotStateUnknown {
		t.Fatalf("invalid key description: physical=%s managed=%s error=%v", d.KeyState, d.ManagedKeyState, err)
	}
}

func TestCertificateMatchingNeedsIndependentTemplateAlgorithm(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := private.Public().(ed25519.PublicKey)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	fields := iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, public))
	fields = append(fields, iso7816.EncodeTLV(0x70, der)...)
	d := DescribeDataObject(iso7816.EncodeTLV(0x53, fields), nil)
	d.Slot = piv.SlotSignature
	if d.CertState != adapters.SlotStatePresent || d.PublicKeyError != nil || !piv.PublicKeysEqual(d.PublicKey, public) {
		t.Fatalf("inspection = %+v", d)
	}
	if err := d.ValidateCertificateKey(public); !errors.Is(err, adapters.ErrCertificateKeyUnsupported) {
		t.Fatalf("certificate supplied the template's algorithm context: %v", err)
	}
	d.SetKeyState(adapters.SlotStatePresent, nil)
	d.Metadata = &adapters.KeyMetadata{Algorithm: adapters.KeyAlgorithmEd25519}
	if err := d.ValidateCertificateKey(public); err != nil {
		t.Fatalf("independent native algorithm did not resolve the template: %v", err)
	}
}

func TestInvalidCertificatePayloadRequiresRecognizedObject(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		err  error
		want bool
	}{
		{"invalid DER", certificateObject([]byte{0x30, 0}, 0), nil, true},
		{"invalid GZIP", certificateObject([]byte{0x30, 0}, 1), nil, true},
		{"unknown CertInfo", certificateObject([]byte{0x30, 0}, 2), nil, false},
		{"ambiguous TLV", []byte{0x53, 2, 0x70}, nil, false},
		{"access failure", nil, iso7816.StatusError(iso7816.SwSecurityNotSatisfied), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := DescribeDataObject(tc.data, tc.err)
			if d.CertState != adapters.SlotStateError || d.InvalidCertificatePayload != tc.want {
				t.Fatalf("state=%s, invalid payload=%t, error=%v", d.CertState, d.InvalidCertificatePayload, d.CertError)
			}
		})
	}
}

func TestDescribeInstalledCertificateWithOutOfProfileKeyUsage(t *testing.T) {
	der, err := os.ReadFile("../../piv/testdata/key-agreement-x25519.der")
	if err != nil {
		t.Fatal(err)
	}
	wantKey, err := piv.CertificatePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	agreement := []byte{0x03, 0x02, 0x03, 0x08}
	if bytes.Count(der, agreement) != 1 {
		t.Fatal("fixture must have one keyAgreement encoding")
	}
	encipherment := []byte{0x03, 0x02, 0x05, 0x20}
	legacyDER := bytes.Replace(der, agreement, encipherment, 1)
	d := DescribeDataObject(certificateObject(legacyDER, 0), nil)
	if d.CertState != adapters.SlotStatePresent || d.InvalidCertificatePayload || !bytes.Equal(d.CertDER, legacyDER) {
		t.Fatalf("installed certificate state=%s, invalid payload=%t, error=%v", d.CertState, d.InvalidCertificatePayload, d.CertError)
	}
	key, err := ResolvedPublicKey(d)
	if err != nil || !piv.PublicKeysEqual(key, wantKey) {
		t.Fatalf("installed certificate public key was not recovered: %v", err)
	}
	if _, err := adapters.ParseCertificateImportKey(legacyDER); !errors.Is(err, adapters.ErrInvalidCertificate) {
		t.Fatalf("import of out-of-profile certificate returned %v", err)
	}
}

func TestStandaloneCertificateEvidenceDoesNotMerge(t *testing.T) {
	der, public := testCertificate(t)
	matchingKey, err := piv.EncodePublicKeyObject(piv.AlgECCP256, public)
	if err != nil {
		t.Fatal(err)
	}
	standardAbsent := DescribeDataObject([]byte{0x53, 0}, nil)
	standalone := DescribeStandaloneDataObject(matchingKey, nil)
	d := MergePublicObjects(standardAbsent, standalone)
	if d.CertState != adapters.SlotStateAbsent || d.KeyState != adapters.SlotStateUnknown || d.ManagedKeyState != adapters.SlotStatePresent || !piv.PublicKeysEqual(d.PublicKey, public) || d.PublicKeyError != nil {
		t.Fatalf("invalid merged key description: %+v", d)
	}
	foreign := DescribeStandaloneDataObject(certificateObject(der, 0), nil)
	d = MergePublicObjects(standardAbsent, foreign)
	if d.CertState != adapters.SlotStateAbsent || d.CertSource != "" || d.CertDER != nil || d.CertRaw != nil || !errors.Is(d.PublicKeyError, piv.ErrMalformedPublicObject) {
		t.Fatalf("standalone certificate changed the standard view: %+v", d)
	}
}

func TestMergePublicObjectsPreservesCertificateSourceAndErrors(t *testing.T) {
	der, _ := testCertificate(t)
	standard := DescribeDataObject(certificateObject(der, 0), nil)
	mirror := standard
	mirror.CertSource = adapters.CertificateSourceMirror
	merged := MergePublicObjects(DescribeDataObject([]byte{0x53, 0}, nil), mirror)
	if merged.CertSource != adapters.CertificateSourceMirror || !bytes.Equal(merged.CertDER, der) || !bytes.Equal(merged.CertRaw, der) || merged.CertState != adapters.SlotStatePresent {
		t.Fatalf("mirror certificate metadata lost: %+v", merged)
	}
	malformedPayload := []byte{0x1f, 0x8b, 0x08}
	malformed := DescribeDataObject(certificateObject(malformedPayload, 1), nil)
	if malformed.CertError == nil || malformed.CertState != adapters.SlotStateError || malformed.CertSource != adapters.CertificateSourceStandard || !bytes.Equal(malformed.CertRaw, malformedPayload) || malformed.CertDER != nil {
		t.Fatalf("invalid gzip certificate diagnostics lost: %+v", malformed)
	}
	malformed.CertSource = adapters.CertificateSourceMirror
	merged = MergePublicObjects(standard, malformed)
	if merged.CertSource != adapters.CertificateSourceStandard || merged.CertState != adapters.SlotStatePresent || !errors.Is(merged.PublicKeyError, malformed.CertError) {
		t.Fatalf("merging malformed mirror hid the error or obscured the standard certificate: %+v", merged)
	}
}

type legacySlotInspector struct{ adapters.Adapter }

func (legacySlotInspector) DescribeSlot(*adapters.Session, piv.Slot) (adapters.SlotDescription, error) {
	return adapters.SlotDescription{}, nil
}

func TestDescribeSlotBindsSnapshot(t *testing.T) {
	mock := emulator.NewCard()
	mock.SetSuccessResponse(0xCB, []byte{0x53, 0})
	session := adapters.NewSession(piv.NewClient(mock))
	for _, adapter := range []adapters.Adapter{nil, legacySlotInspector{}} {
		d, err := DescribeSlotWithSession(session, adapter, piv.SlotSignature)
		if err != nil || d.Slot != piv.SlotSignature || d.KeyMetadataObservation != adapters.KeyMetadataUnobserved {
			t.Fatalf("%T description slot = %s, metadata = %v, error = %v", adapter, d.Slot, d.KeyMetadataObservation, err)
		}
	}
}

func TestPublicStorageStates(t *testing.T) {
	readErr := errors.New("disconnected")
	for _, tc := range []struct {
		name              string
		data              []byte
		err               error
		physical, managed adapters.SlotState
		want              error
	}{
		{"missing", nil, iso7816.StatusError(iso7816.SwFileNotFound), adapters.SlotStateUnknown, adapters.SlotStateAbsent, nil},
		{"empty", []byte{0x53, 0}, nil, adapters.SlotStateUnknown, adapters.SlotStateAbsent, nil},
		{"historical empty", []byte{0x53, 5, 0x71, 1, 0, 0xFE, 0}, nil, adapters.SlotStateUnknown, adapters.SlotStateAbsent, nil},
		{"algorithm only", []byte{0x53, 3, 0x80, 1, piv.AlgECCP256}, nil, adapters.SlotStateError, adapters.SlotStateError, piv.ErrMalformedPublicObject},
		{"malformed", []byte{0x53, 1, 0x70}, nil, adapters.SlotStateError, adapters.SlotStateError, piv.ErrMalformedPublicObject},
		{"read error", nil, readErr, adapters.SlotStateError, adapters.SlotStateError, readErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := DescribeDataObject(tc.data, tc.err)
			if d.KeyState != tc.physical || d.ManagedKeyState != tc.managed || (tc.want == nil && d.PublicKeyError != nil) || (tc.want != nil && !errors.Is(d.PublicKeyError, tc.want)) {
				t.Fatalf("state: %+v", d)
			}
		})
	}
}

func TestLegacyUnknownTemplateRetainsCertificateAlgorithmConstraint(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	template := &x509.Certificate{SerialNumber: big.NewInt(12)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	legacy := iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, public))
	combined := iso7816.EncodeTLV(0x53, append(legacy, iso7816.EncodeTLV(0x70, der)...))
	description := DescribeDataObject(combined, nil)
	algorithm, err := piv.PublicKeyAlgorithm(description.PublicKey)
	if err != nil || algorithm != piv.AlgEd25519 || description.PublicKeySource != adapters.PublicKeySourceStoredTemplate || description.PublicKeyError != nil {
		t.Fatalf("legacy template lost its certificate constraint: %+v, err=%v", description, err)
	}
	contradictory, err := piv.EncodePublicKeyObject(piv.AlgX25519, &piv.OpaquePublicKey{Algorithm: piv.AlgX25519, Raw: public})
	if err != nil {
		t.Fatal(err)
	}
	merged := MergePublicObjects(description, DescribeStandaloneDataObject(contradictory, nil))
	if !errors.Is(merged.PublicKeyError, piv.ErrPublicKeyConflict) {
		t.Fatalf("merged public objects hid incompatible algorithms: %+v", merged)
	}
}
