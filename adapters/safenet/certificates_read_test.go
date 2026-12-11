package safenet

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestReadCertificateRequiresNonemptyPayload(t *testing.T) {
	const slot = piv.SlotSignature
	missing := publicObjectReply{sw: iso7816.SwFileNotFound}
	empty := publicObjectReply{data: buildCertificateObject(nil), sw: iso7816.SwSuccess}
	for _, tc := range []struct {
		name     string
		standard publicObjectReply
		mirror   publicObjectReply
	}{{"standard", empty, missing}, {"mirror", missing, empty}} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NewAdapter().ReadCertificate(publicObjectSession(t, slot, tc.standard, tc.mirror), slot)
			if got != nil || !errors.Is(err, piv.ErrMalformedPublicObject) {
				t.Fatalf("empty certificate read = %X, %v", got, err)
			}
		})
	}
	legacy := []byte{0x30, 0x01, 0x00}
	opaque := publicObjectReply{data: buildCertificateObject(legacy), sw: iso7816.SwSuccess}
	got, err := NewAdapter().ReadCertificate(publicObjectSession(t, slot, missing, opaque), slot)
	if err != nil || !bytes.Equal(got, legacy) {
		t.Fatalf("opaque legacy certificate read = %X, %v", got, err)
	}
}

func TestReadCompressedCertificateFromStandardAndMirror(t *testing.T) {
	cert := mustCreateSafeNetTestCertificate(t)
	var payload bytes.Buffer
	writer := gzip.NewWriter(&payload)
	if _, err := writer.Write(cert); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	object := iso7816.EncodeTLV(0x70, payload.Bytes())
	object = append(object, iso7816.EncodeTLV(0x71, []byte{1})...)
	object = append(object, iso7816.EncodeTLV(0xFE, nil)...)
	compressed := publicObjectReply{data: iso7816.EncodeTLV(0x53, object), sw: iso7816.SwSuccess}
	missing := publicObjectReply{sw: iso7816.SwFileNotFound}
	for _, tc := range []struct {
		source   adapters.CertificateSource
		standard publicObjectReply
		mirror   publicObjectReply
	}{
		{adapters.CertificateSourceStandard, compressed, missing},
		{adapters.CertificateSourceMirror, missing, compressed},
	} {
		t.Run(string(tc.source), func(t *testing.T) {
			const slot = piv.SlotSignature
			adapter := NewAdapter()
			got, err := adapter.ReadCertificate(publicObjectSession(t, slot, tc.standard, tc.mirror), slot)
			if err != nil || !bytes.Equal(got, cert) {
				t.Fatalf("decoded certificate = %X, %v", got, err)
			}
			d, err := adapter.DescribeSlot(publicObjectSession(t, slot, tc.standard, tc.mirror), slot)
			if err != nil || d.Slot != slot || d.CertSource != tc.source || d.CertState != adapters.SlotStatePresent ||
				!bytes.Equal(d.CertDER, cert) || !bytes.Equal(d.CertRaw, payload.Bytes()) {
				t.Fatalf("certificate description = %+v, %v", d, err)
			}
		})
	}
}

func TestReadableMirrorDoesNotHideStandardCertificateFailure(t *testing.T) {
	const slot = piv.SlotSignature
	mirror := publicObjectReply{data: buildCertificateObject(mustCreateSafeNetTestCertificate(t)), sw: iso7816.SwSuccess}
	adapter := NewAdapter()
	denied := publicObjectReply{sw: iso7816.SwSecurityNotSatisfied}
	if _, err := adapter.ReadCertificate(publicObjectSession(t, slot, denied, mirror), slot); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("standard read error = %v, want access denied", err)
	}
	badGzip := iso7816.EncodeTLV(0x70, []byte{1, 2, 3})
	badGzip = append(badGzip, iso7816.EncodeTLV(0x71, []byte{1})...)
	malformed := publicObjectReply{data: iso7816.EncodeTLV(0x53, badGzip), sw: iso7816.SwSuccess}
	if _, err := adapter.ReadCertificate(publicObjectSession(t, slot, malformed, mirror), slot); err == nil || isKeyNotFound(err) {
		t.Fatalf("standard certificate decode failure was lost: %v", err)
	}
	brokenTemplate := publicObjectReply{
		data: iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, []byte{0x86})),
		sw:   iso7816.SwSuccess,
	}
	got, err := adapter.ReadCertificate(publicObjectSession(t, slot, brokenTemplate, mirror), slot)
	if got != nil || !errors.Is(err, piv.ErrMalformedPublicObject) || isKeyNotFound(err) {
		t.Fatalf("malformed standard key template was hidden by the mirror: certificate=%X error=%v", got, err)
	}
}

func TestReadableMirrorDoesNotHideAbsenceLikeExchangeFailures(t *testing.T) {
	const slot = piv.SlotSignature
	missing := iso7816.StatusError(iso7816.SwFileNotFound)
	transport := errors.New("standard transport failed")
	mirror := publicObjectReply{data: buildCertificateObject(mustCreateSafeNetTestCertificate(t)), sw: iso7816.SwSuccess}
	for _, tc := range []struct {
		name          string
		standard      publicObjectReply
		continuations []uint16
	}{
		{name: "GET RESPONSE", standard: publicObjectReply{sw: 0x6101}, continuations: []uint16{iso7816.SwFileNotFound}},
		{name: "transport", standard: publicObjectReply{err: errors.Join(transport, missing)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certificate, err := NewAdapter().ReadCertificate(publicObjectSession(t, slot, tc.standard, mirror, tc.continuations...), slot)
			if certificate != nil || !errors.Is(err, missing) || (tc.standard.err != nil && !errors.Is(err, transport)) {
				t.Fatalf("read returned %X, %v", certificate, err)
			}
		})
	}
}

func TestDirectReadersDistinguishEmptyPublicObjects(t *testing.T) {
	certificate := mustCreateSafeNetTestCertificate(t)
	parsedCertificate, err := x509.ParseCertificate(certificate)
	if err != nil {
		t.Fatal(err)
	}
	point, err := parsedCertificate.PublicKey.(*ecdsa.PublicKey).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	keyObject := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)))
	storedKey, err := piv.ParsePublicKeyObject(keyObject)
	if err != nil {
		t.Fatal(err)
	}
	empty := publicObjectReply{data: []byte{0x53, 0x00}, sw: iso7816.SwSuccess}
	missing := publicObjectReply{sw: iso7816.SwFileNotFound}
	wrongData := publicObjectReply{sw: iso7816.SwWrongData}
	for _, slot := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth} {
		for _, tc := range []struct {
			name         string
			standard     publicObjectReply
			mirror       publicObjectReply
			wantCert     bool
			wantKey      bool
			wantTemplate bool
		}{
			{name: "empty standard", standard: empty, mirror: missing},
			{name: "empty mirror", standard: missing, mirror: empty},
			{name: "both empty", standard: empty, mirror: empty},
			{name: "both missing wrong data", standard: wrongData, mirror: wrongData},
			{name: "empty standard missing mirror wrong data", standard: empty, mirror: wrongData},
			{name: "standard key missing mirror wrong data", standard: publicObjectReply{data: keyObject, sw: iso7816.SwSuccess}, mirror: wrongData, wantKey: true, wantTemplate: true},
			{name: "mirror key missing standard wrong data", standard: wrongData, mirror: publicObjectReply{data: keyObject, sw: iso7816.SwSuccess}, wantKey: true, wantTemplate: true},
			{name: "standard certificate missing mirror wrong data", standard: publicObjectReply{data: buildCertificateObject(certificate), sw: iso7816.SwSuccess}, mirror: wrongData, wantCert: true, wantKey: true},
			{name: "mirror certificate missing standard wrong data", standard: wrongData, mirror: publicObjectReply{data: buildCertificateObject(certificate), sw: iso7816.SwSuccess}, wantCert: true, wantKey: true},
			{name: "referenced data missing", standard: empty, mirror: publicObjectReply{sw: iso7816.SwReferencedDataNotFound}},
			{name: "standard key only", standard: publicObjectReply{data: keyObject, sw: iso7816.SwSuccess}, mirror: missing, wantKey: true, wantTemplate: true},
			{name: "mirror key only", standard: empty, mirror: publicObjectReply{data: keyObject, sw: iso7816.SwSuccess}, wantKey: true, wantTemplate: true},
			{name: "standard certificate", standard: publicObjectReply{data: buildCertificateObject(certificate), sw: iso7816.SwSuccess}, mirror: missing, wantCert: true, wantKey: true},
			{name: "mirror certificate", standard: empty, mirror: publicObjectReply{data: buildCertificateObject(certificate), sw: iso7816.SwSuccess}, wantCert: true, wantKey: true},
			{name: "mirror template preferred to standard certificate", standard: publicObjectReply{data: buildCertificateObject(certificate), sw: iso7816.SwSuccess}, mirror: publicObjectReply{data: keyObject, sw: iso7816.SwSuccess}, wantCert: true, wantKey: true, wantTemplate: true},
			{name: "standard template with mirror certificate", standard: publicObjectReply{data: keyObject, sw: iso7816.SwSuccess}, mirror: publicObjectReply{data: buildCertificateObject(certificate), sw: iso7816.SwSuccess}, wantCert: true, wantKey: true, wantTemplate: true},
		} {
			t.Run(slot.String()+"/"+tc.name, func(t *testing.T) {
				adapter := NewAdapter()
				cert, certErr := adapter.ReadCertificate(publicObjectSession(t, slot, tc.standard, tc.mirror), slot)
				if tc.wantCert {
					if certErr != nil || !bytes.Equal(cert, certificate) {
						t.Fatalf("certificate = %X, %v; want readable certificate", cert, certErr)
					}
				} else if !isKeyNotFound(certErr) || len(cert) != 0 {
					t.Fatalf("certificate = %X, %v; want public-object absence", cert, certErr)
				}
				key, keyErr := adapter.ReadPublicKey(publicObjectSession(t, slot, tc.standard, tc.mirror), slot)
				if tc.wantKey {
					wantKey := parsedCertificate.PublicKey
					if tc.wantTemplate {
						wantKey = storedKey
					}
					if keyErr != nil || !publicKeysEqual(key, wantKey) {
						t.Fatalf("public key = %v, %v; want readable public key", key, keyErr)
					}
				} else if !isKeyNotFound(keyErr) || key != nil {
					t.Fatalf("public key = %v, %v; want public-object absence", key, keyErr)
				}
				description, err := adapter.DescribeSlot(publicObjectSession(t, slot, tc.standard, tc.mirror), slot)
				if err != nil || description.KeyState != adapters.SlotStateUnknown || description.KeyUnknownReason != adapters.KeyUnknownReasonUnobservable {
					t.Fatalf("public storage must not prove private-key absence: %+v, %v", description, err)
				}
				wantCertState := adapters.SlotStateAbsent
				if tc.wantCert {
					wantCertState = adapters.SlotStatePresent
				}
				if description.CertState != wantCertState {
					t.Fatalf("certificate state = %s, want %s", description.CertState, wantCertState)
				}
			})
		}
	}
}

func TestDirectReadersPreservePublicObjectFailuresForAllSlots(t *testing.T) {
	transportErr := errors.New("test card disconnected")
	for _, slot := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth} {
		for _, tc := range []struct {
			name  string
			reply publicObjectReply
		}{
			{name: "access denied", reply: publicObjectReply{sw: iso7816.SwSecurityNotSatisfied}},
			{name: "transport failure", reply: publicObjectReply{err: transportErr}},
			{name: "malformed TLV", reply: publicObjectReply{data: []byte{0x53, 0x01, 0x70}, sw: iso7816.SwSuccess}},
			{name: "unexpected tag", reply: publicObjectReply{data: iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x42, nil)), sw: iso7816.SwSuccess}},
			{name: "duplicate key template", reply: publicObjectReply{data: iso7816.EncodeTLV(0x53, []byte{0x7F, 0x49, 0x00, 0x7F, 0x49, 0x00}), sw: iso7816.SwSuccess}},
		} {
			for _, source := range []string{"standard", "mirror"} {
				for _, other := range []struct {
					name  string
					reply publicObjectReply
				}{
					{name: "other missing", reply: publicObjectReply{sw: iso7816.SwFileNotFound}},
					{name: "other empty", reply: publicObjectReply{data: []byte{0x53, 0x00}, sw: iso7816.SwSuccess}},
					{name: "other wrong data", reply: publicObjectReply{sw: iso7816.SwWrongData}},
				} {
					t.Run(slot.String()+"/"+source+"/"+tc.name+"/"+other.name, func(t *testing.T) {
						standard, mirror := other.reply, other.reply
						if source == "standard" {
							standard = tc.reply
						} else {
							mirror = tc.reply
						}
						_, certErr := NewAdapter().ReadCertificate(publicObjectSession(t, slot, standard, mirror), slot)
						_, keyErr := NewAdapter().ReadPublicKey(publicObjectSession(t, slot, standard, mirror), slot)
						for _, err := range []error{certErr, keyErr} {
							if err == nil || isKeyNotFound(err) {
								t.Fatalf("public-object failure became absence or success: certificate=%v, key=%v", certErr, keyErr)
							}
							if tc.reply.sw != iso7816.SwSuccess && tc.reply.sw != 0 && !iso7816.IsStatus(err, tc.reply.sw) {
								t.Fatalf("read error = %v, want status %04X", err, tc.reply.sw)
							}
							if tc.reply.err != nil && !errors.Is(err, tc.reply.err) {
								t.Fatalf("read error = %v, want transport error %v", err, tc.reply.err)
							}
						}
					})
				}
			}
		}
	}
}

func TestReadPublicKeyPreservesCertificateDERErrorForAllSlots(t *testing.T) {
	der := []byte{0x30, 0x01, 0x00}
	_, wantErr := x509.ParseCertificate(der)
	for _, slot := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth} {
		for _, source := range []string{"standard", "mirror"} {
			t.Run(slot.String()+"/"+source, func(t *testing.T) {
				standard, mirror := publicObjectReply{sw: iso7816.SwFileNotFound}, publicObjectReply{sw: iso7816.SwFileNotFound}
				certificate := publicObjectReply{data: buildCertificateObject(der), sw: iso7816.SwSuccess}
				if source == "standard" {
					standard = certificate
				} else {
					mirror = certificate
				}
				_, err := NewAdapter().ReadPublicKey(publicObjectSession(t, slot, standard, mirror), slot)
				if err == nil || !strings.Contains(err.Error(), wantErr.Error()) {
					t.Fatalf("read error = %v, want certificate DER error %v", err, wantErr)
				}
			})
		}
	}
}

func TestDirectReadersMissingCardAuthMirrorWithEmptyStandard(t *testing.T) {
	standard := publicObjectReply{data: []byte{0x53, 0x00}, sw: iso7816.SwSuccess}
	mirror := publicObjectReply{sw: iso7816.SwWrongData}
	_, certErr := NewAdapter().ReadCertificate(publicObjectSession(t, piv.SlotCardAuth, standard, mirror), piv.SlotCardAuth)
	_, keyErr := NewAdapter().ReadPublicKey(publicObjectSession(t, piv.SlotCardAuth, standard, mirror), piv.SlotCardAuth)
	if !isKeyNotFound(certErr) || !isKeyNotFound(keyErr) {
		t.Fatalf("empty card-auth public storage = certificate %v, key %v; want absence", certErr, keyErr)
	}
}

func TestReadCertificatePreservesKeyTemplateErrorWhenCertificateIsAbsent(t *testing.T) {
	unreadable := publicObjectReply{data: []byte{0x53, 0x03, 0x7F, 0x49, 0x00}, sw: iso7816.SwSuccess}
	missing := publicObjectReply{sw: iso7816.SwWrongData}
	for _, slot := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth} {
		for _, source := range []string{"standard", "mirror", "both"} {
			t.Run(slot.String()+"/"+source, func(t *testing.T) {
				standard, mirror := missing, missing
				if source != "mirror" {
					standard = unreadable
				}
				if source != "standard" {
					mirror = unreadable
				}
				adapter := NewAdapter()
				description, err := adapter.DescribeSlot(publicObjectSession(t, slot, standard, mirror), slot)
				if err != nil || description.CertState != adapters.SlotStateAbsent || description.CertError != nil || description.KeyState != adapters.SlotStateError {
					t.Fatalf("slot description = %+v, %v; want absent certificate and unreadable key", description, err)
				}
				certificate, err := adapter.ReadCertificate(publicObjectSession(t, slot, standard, mirror), slot)
				var templateErr *piv.UnsupportedPublicKeyError
				if certificate != nil || !errors.As(err, &templateErr) || isKeyNotFound(err) {
					t.Fatalf("certificate = %X, %v; want preserved template failure", certificate, err)
				}
				_, err = adapter.ReadPublicKey(publicObjectSession(t, slot, standard, mirror), slot)
				var keyErr *piv.UnsupportedPublicKeyError
				if !errors.As(err, &keyErr) || isKeyNotFound(err) {
					t.Fatalf("public key error = %v; want preserved template failure", err)
				}
			})
		}
	}
}

func TestDirectReadersPreservePublicObjectErrorPrecedence(t *testing.T) {
	for _, slot := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth} {
		for _, tc := range []struct {
			name       string
			standardSW uint16
			mirrorSW   uint16
			wantSW     uint16
		}{
			{name: "mirror failure before standard failure", standardSW: iso7816.SwSecurityNotSatisfied, mirrorSW: iso7816.SwUnknown, wantSW: iso7816.SwUnknown},
			{name: "standard failure before mirror absence", standardSW: iso7816.SwSecurityNotSatisfied, mirrorSW: iso7816.SwWrongData, wantSW: iso7816.SwSecurityNotSatisfied},
			{name: "mirror failure before standard absence", standardSW: iso7816.SwWrongData, mirrorSW: iso7816.SwSecurityNotSatisfied, wantSW: iso7816.SwSecurityNotSatisfied},
			{name: "mirror status when both absent", standardSW: iso7816.SwFileNotFound, mirrorSW: iso7816.SwReferencedDataNotFound, wantSW: iso7816.SwReferencedDataNotFound},
		} {
			t.Run(slot.String()+"/"+tc.name, func(t *testing.T) {
				standard, mirror := publicObjectReply{sw: tc.standardSW}, publicObjectReply{sw: tc.mirrorSW}
				_, certErr := NewAdapter().ReadCertificate(publicObjectSession(t, slot, standard, mirror), slot)
				_, keyErr := NewAdapter().ReadPublicKey(publicObjectSession(t, slot, standard, mirror), slot)
				keySW := tc.wantSW
				if isKeyNotFound(certErr) {
					keySW = iso7816.SwFileNotFound
				}
				if !iso7816.IsStatus(certErr, tc.wantSW) || !iso7816.IsStatus(keyErr, keySW) {
					t.Fatalf("certificate error = %v, public key error = %v; want status %04X", certErr, keyErr, tc.wantSW)
				}
			})
		}
	}
}

type publicObjectReply struct {
	data []byte
	sw   uint16
	err  error
}

func publicObjectSession(t *testing.T, slot piv.Slot, standard, mirror publicObjectReply, continuations ...uint16) *adapters.Session {
	t.Helper()
	standardTag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		t.Fatal(err)
	}
	mirrorTag, err := mirrorObjectTag(slot)
	if err != nil {
		t.Fatal(err)
	}
	card := emulator.NewCard()
	for _, sw := range continuations {
		card.EnqueueResponse(0xC0, nil, sw)
	}
	card.RegisterINSHandler(0xCB, func(_ *emulator.Card, raw []byte) ([]byte, error) {
		command, err := iso7816.ParseCommand(raw)
		if err != nil {
			return nil, err
		}
		for tag, reply := range map[uint]publicObjectReply{standardTag: standard, mirrorTag: mirror} {
			if bytes.Equal(command.Data, iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(tag))) {
				return emulator.BuildResponse(reply.data, reply.sw), reply.err
			}
		}
		return nil, fmt.Errorf("unexpected GET DATA: %X", command.Data)
	})
	return adapters.NewSession(piv.NewClient(card))
}

// isKeyNotFound inspects the status in a returned diagnostic. Decisions about
// the original command require confirmedCertificateAbsence instead.
func isKeyNotFound(err error) bool {
	return iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound)
}
