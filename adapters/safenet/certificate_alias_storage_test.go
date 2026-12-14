package safenet

import (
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

func TestSafeNetCertificateDeletionWithUnknownStorage(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	key := certificate.PublicKey.(*ecdsa.PublicKey)
	for _, status := range []uint16{iso7816.SwFileNotFound, iso7816.SwReferencedDataNotFound, iso7816.SwWrongData, iso7816.SwInsNotSupported, iso7816.SwClaNotSupported} {
		for _, aliased := range []bool{false, true} {
			t.Run(iso7816.StatusError(status).Error()+"/aliased="+map[bool]string{false: "false", true: "true"}[aliased], func(t *testing.T) {
				state := map[uint][]byte{standard: buildCertificateObject(der), mirror: buildCertificateObject(der)}
				var fail uint
				aliases := map[uint]uint{}
				wantWrites := []uint{mirror, standard}
				if aliased {
					aliases[mirror] = standard
					wantWrites = []uint{mirror}
				}
				card, _, writes := safeNetCertificateMutationCardWithAliases(t, state, &fail, aliases)
				transport := &safeNetCertificateLabelError{Card: card, status: status}
				session := func() *adapters.Session {
					return adapters.NewSession(piv.NewClient(transport), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
				}
				adapter := NewAdapter()
				for _, change := range []func(*adapters.Session, piv.Slot, []byte) (bool, error){adapter.CertificateChangeNeeded, adapter.ApplyCertificateChange} {
					changed, err := change(session(), slot, der)
					if changed || !errors.Is(err, adapters.ErrCertificateKeyUnavailable) {
						t.Fatalf("unconfirmed certificate-only import: changed=%t, err=%v", changed, err)
					}
					requireNoSafeNetCertificateWrite(t, card)
				}
				needed, err := adapter.CertificateChangeNeeded(session(), slot, nil)
				if err != nil || !needed {
					t.Fatalf("preview: needed=%t, err=%v", needed, err)
				}
				requireNoSafeNetCertificateWrite(t, card)
				changed, err := adapter.ApplyCertificateChange(session(), slot, nil)
				if err != nil || !changed || !slices.Equal(*writes, wantWrites) {
					t.Fatalf("deletion: changed=%t, writes=%X, err=%v", changed, *writes, err)
				}
				storedTag := mirror
				if aliased {
					storedTag = standard
				}
				requireSafeNetMirrorKey(t, state[storedTag], key, true)
				got, err := adapter.ReadPublicKey(session(), slot)
				if err != nil || !piv.PublicKeysEqual(got, key) {
					t.Fatalf("key after reconnect: %v", err)
				}
			})
		}
	}
}

type safeNetCertificateLabelError struct {
	*emulator.Card
	status uint16
}

func (c *safeNetCertificateLabelError) Transmit(raw []byte) ([]byte, error) {
	if len(raw) > 1 && raw[1] == 0xCB {
		tag, err := dataTagFromGetDataCommand(raw)
		if err != nil {
			return nil, err
		}
		if tag == 0x5FFF12 {
			return emulator.BuildResponse(nil, c.status), nil
		}
	}
	return c.Card.Transmit(raw)
}

func TestSafeNetMixedAliasedCertificateRenewal(t *testing.T) {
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
	for _, known := range []bool{false, true} {
		t.Run(map[bool]string{false: "unknown topology", true: "known Fusion"}[known], func(t *testing.T) {
			state := map[uint][]byte{standard: iso7816.EncodeTLV(0x53, fields)}
			if known {
				label := "eToken Fusion NFC PIV"
				state[0x5FFF12] = iso7816.EncodeTLV(0x53, append([]byte{0x80, 0x00, 0x11, 0x01, byte(len(label))}, label...))
			}
			var fail uint
			card, session, writes := safeNetCertificateMutationCardWithAliases(t, state, &fail, map[uint]uint{mirror: standard})
			adapter := NewAdapter()
			changed, err := adapter.ApplyCertificateChange(session(), slot, der)
			if err != nil || changed {
				t.Fatalf("identical import: changed=%t, err=%v", changed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
			needed, err := adapter.CertificateChangeNeeded(session(), slot, renewed)
			if !known {
				if needed || !errors.Is(err, adapters.ErrCertificateKeyStorageUnavailable) {
					t.Fatalf("unconfirmed renewal preview: needed=%t, err=%v", needed, err)
				}
				changed, err = adapter.ApplyCertificateChange(session(), slot, renewed)
				if changed || !errors.Is(err, adapters.ErrCertificateKeyStorageUnavailable) {
					t.Fatalf("unconfirmed renewal: changed=%t, err=%v", changed, err)
				}
				requireNoSafeNetCertificateWrite(t, card)
				return
			}
			if err != nil || !needed {
				t.Fatalf("renewal preview: needed=%t, err=%v", needed, err)
			}
			changed, err = adapter.ApplyCertificateChange(session(), slot, renewed)
			if err != nil || !changed || !slices.Equal(*writes, []uint{standard}) {
				t.Fatalf("renewal: changed=%t, writes=%X, err=%v", changed, *writes, err)
			}
			card.TransmittedCommands, *writes = nil, nil
			changed, err = adapter.ApplyCertificateChange(session(), slot, renewed)
			if err != nil || changed {
				t.Fatalf("renewed identical import: changed=%t, err=%v", changed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
			enqueueManagementAuthenticate(card)
			changed, err = adapter.ApplyCertificateChange(session(), slot, nil)
			if err != nil || !changed || !slices.Equal(*writes, []uint{mirror}) {
				t.Fatalf("remove renewed certificate: changed=%t, writes=%X, err=%v", changed, *writes, err)
			}
			requireSafeNetMirrorKey(t, state[standard], key, true)
		})
	}
}

func TestSafeNetAliasedBareTemplateImportNeedsKnownStorage(t *testing.T) {
	const slot = piv.SlotSignature
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	der := mustCreateSafeNetTestCertificate(t)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	key := certificate.PublicKey.(*ecdsa.PublicKey)
	object, err := encodePublicObject(piv.AlgECCP256, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, known := range []bool{false, true} {
		t.Run(map[bool]string{false: "unknown topology", true: "known Fusion"}[known], func(t *testing.T) {
			state := map[uint][]byte{standard: object}
			if known {
				label := "eToken Fusion NFC PIV"
				state[0x5FFF12] = iso7816.EncodeTLV(0x53, append([]byte{0x80, 0x00, 0x11, 0x01, byte(len(label))}, label...))
			}
			var fail uint
			card, session, writes := safeNetCertificateMutationCardWithAliases(t, state, &fail, map[uint]uint{mirror: standard})
			adapter := NewAdapter()
			needed, err := adapter.CertificateChangeNeeded(session(), slot, der)
			if !known {
				if needed || !errors.Is(err, adapters.ErrCertificateKeyStorageUnavailable) {
					t.Fatalf("unconfirmed initial import preview: needed=%t, err=%v", needed, err)
				}
				changed, err := adapter.ApplyCertificateChange(session(), slot, der)
				if changed || !errors.Is(err, adapters.ErrCertificateKeyStorageUnavailable) {
					t.Fatalf("unconfirmed initial import: changed=%t, err=%v", changed, err)
				}
				requireNoSafeNetCertificateWrite(t, card)
				return
			}
			if err != nil || !needed {
				t.Fatalf("known initial import preview: needed=%t, err=%v", needed, err)
			}
			changed, err := adapter.ApplyCertificateChange(session(), slot, der)
			if err != nil || !changed || !slices.Equal(*writes, []uint{standard}) {
				t.Fatalf("known initial import: changed=%t, writes=%X, err=%v", changed, *writes, err)
			}
			card.TransmittedCommands, *writes = nil, nil
			changed, err = adapter.ApplyCertificateChange(session(), slot, der)
			if err != nil || changed {
				t.Fatalf("known repeat import: changed=%t, err=%v", changed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}
