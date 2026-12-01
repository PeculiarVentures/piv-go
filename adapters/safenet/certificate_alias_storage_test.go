package safenet

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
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
				for _, apply := range []bool{false, true} {
					changed, err := adapter.changeCertificate(session(), slot, der, apply)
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
