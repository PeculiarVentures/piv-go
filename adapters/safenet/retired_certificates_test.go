package safenet

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func retiredCertificateTestSession(card piv.Card) *adapters.Session {
	return adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(fusionRSAReader),
		adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
}

func retiredCertificateTestTarget(t *testing.T, slot piv.Slot) fusionSlot {
	t.Helper()
	target, err := fusionSlotForSlot(slot)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func retiredCertificateTestMaterial(t *testing.T) (der, renewal, object []byte, key *ecdsa.PublicKey) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for serial, output := range []*[]byte{&der, &renewal} {
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(serial + 1))}
		*output, err = x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
		if err != nil {
			t.Fatal(err)
		}
	}
	object, err = encodePublicObject(piv.AlgECCP256, private.Public())
	if err != nil {
		t.Fatal(err)
	}
	return der, renewal, object, &private.PublicKey
}

func retiredCertificateTestLabel() []byte {
	label := "eToken Fusion NFC PIV"
	return iso7816.EncodeTLV(0x53, append([]byte{0x80, 0, 0x11, 1, byte(len(label))}, label...))
}

func TestFusionRetiredCertificateStorageViews(t *testing.T) {
	der, renewal, template, key := retiredCertificateTestMaterial(t)
	for _, tc := range []struct {
		name                    string
		slot                    piv.Slot
		standard, mirror, alias bool
	}{
		{name: "standard template only", slot: 0x82, standard: true},
		{name: "matching independent templates", slot: 0x83, standard: true, mirror: true},
		{name: "matching aliased templates", slot: 0x83, standard: true, alias: true},
		{name: "mirror template only", slot: 0x95, mirror: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := retiredCertificateTestTarget(t, tc.slot)
			objects := map[uint][]byte{0x5FFF12: retiredCertificateTestLabel()}
			if tc.standard {
				objects[target.standardTag] = template
			}
			if tc.mirror {
				objects[target.mirrorTag] = template
			}
			aliases := map[uint]uint{}
			if tc.alias {
				aliases[target.mirrorTag] = target.standardTag
			}
			var fail uint
			card, _, writes := safeNetCertificateMutationCardWithAliases(t, objects, &fail, aliases)
			adapter := NewAdapter()
			installWrites, removeWrites := []uint{target.standardTag}, []uint{target.standardTag}
			if tc.standard && !tc.mirror && !tc.alias {
				installWrites = []uint{target.mirrorTag, target.standardTag}
			}
			if tc.alias {
				removeWrites = []uint{target.mirrorTag}
			}
			for _, change := range []struct {
				cert   []byte
				writes []uint
			}{
				{der, installWrites},
				{der, nil},
				{renewal, []uint{target.standardTag}},
				{nil, removeWrites},
				{nil, nil},
				{der, []uint{target.standardTag}},
			} {
				*writes, card.TransmittedCommands = nil, nil
				if needed, err := adapter.CertificateChangeNeeded(retiredCertificateTestSession(card), tc.slot, change.cert); err != nil || needed != (len(change.writes) > 0) {
					t.Fatalf("preview = %t, %v, want %t", needed, err, len(change.writes) > 0)
				}
				requireNoSafeNetCertificateWrite(t, card)
				if len(change.writes) > 0 {
					enqueueManagementAuthenticate(card)
				}
				changed, err := adapter.ApplyCertificateChange(retiredCertificateTestSession(card), tc.slot, change.cert)
				if err != nil || changed != (len(change.writes) > 0) || !slices.Equal(*writes, change.writes) {
					t.Fatalf("apply = %t, %v; writes = %X, want %X", changed, err, *writes, change.writes)
				}
				if !changed {
					requireNoSafeNetCertificateWrite(t, card)
				}
				exported, err := adapter.ReadCertificate(retiredCertificateTestSession(card), tc.slot)
				if change.cert == nil {
					if exported != nil || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
						t.Fatalf("certificate still readable after removal: %v", err)
					}
					storedTag := target.mirrorTag
					if tc.alias {
						storedTag = target.standardTag
					}
					requireSafeNetMirrorKey(t, objects[storedTag], key, tc.alias)
				} else if err != nil || !bytes.Equal(exported, change.cert) {
					t.Fatalf("exported certificate mismatch: %v", err)
				}
				got, err := adapter.ReadPublicKey(retiredCertificateTestSession(card), tc.slot)
				if err != nil || !piv.PublicKeysEqual(got, key) {
					t.Fatalf("public key changed: %v", err)
				}
			}
		})
	}
}

func TestFusionRetiredCertificateOnlyViews(t *testing.T) {
	der, renewal, _, key := retiredCertificateTestMaterial(t)
	target := retiredCertificateTestTarget(t, 0x95)
	for _, tc := range []struct {
		name       string
		standard   bool
		mirror     bool
		renew      bool
		wantWrites []uint
	}{
		{name: "standard only", standard: true, wantWrites: []uint{target.mirrorTag, target.standardTag}},
		{name: "mirror only", mirror: true, wantWrites: []uint{target.mirrorTag}},
		{name: "identical independent copies", standard: true, mirror: true, renew: true, wantWrites: []uint{target.standardTag, target.mirrorTag}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := map[uint][]byte{0x5FFF12: retiredCertificateTestLabel()}
			if tc.standard {
				objects[target.standardTag] = buildCertificateObject(der)
			}
			if tc.mirror {
				objects[target.mirrorTag] = buildCertificateObject(der)
			}
			var fail uint
			card, _, writes := safeNetCertificateMutationCard(t, objects, &fail)
			adapter := NewAdapter()
			var desired []byte
			if tc.renew {
				desired = renewal
			} else if needed, err := adapter.CertificateChangeNeeded(retiredCertificateTestSession(card), target.slot, renewal); needed || !errors.Is(err, adapters.ErrCertificateKeyUnavailable) {
				t.Fatalf("renewal on one certificate-only view = %t, %v", needed, err)
			}
			changed, err := adapter.ApplyCertificateChange(retiredCertificateTestSession(card), target.slot, desired)
			if !changed || err != nil || !slices.Equal(*writes, tc.wantWrites) {
				t.Fatalf("change = %t, %v; writes = %X, want %X", changed, err, *writes, tc.wantWrites)
			}
			if tc.renew {
				if !bytes.Equal(objects[target.standardTag], buildCertificateObject(renewal)) {
					t.Fatal("renewal did not install the new DER")
				}
				requireSafeNetMirrorKey(t, objects[target.mirrorTag], key, true)
				if changed, err := adapter.ApplyCertificateChange(retiredCertificateTestSession(card), target.slot, renewal); changed || err != nil {
					t.Fatalf("repeat independent certificate-only renewal = %t, %v", changed, err)
				}
				return
			}
			requireSafeNetMirrorKey(t, objects[target.mirrorTag], key, true)
		})
	}
}

func TestFusionRetiredCertificateRefusesInvalidEvidence(t *testing.T) {
	der, _, template, _ := retiredCertificateTestMaterial(t)
	foreign, _, _, foreignKey := retiredCertificateTestMaterial(t)
	recovered, err := piv.EncodeRecoveredPublicKeyTemplateObject(piv.AlgECCP256, foreignKey)
	if err != nil {
		t.Fatal(err)
	}
	target := retiredCertificateTestTarget(t, 0x83)
	for _, tc := range []struct {
		name             string
		standard, mirror []byte
		der              []byte
		want             error
	}{
		{name: "missing key", der: der, want: adapters.ErrCertificateKeyUnavailable},
		{name: "wrong certificate key", mirror: template, der: foreign, want: adapters.ErrCertificateKeyMismatch},
		{name: "conflicting recovery during install", standard: recovered, mirror: template, der: der, want: adapters.ErrCertificateKeyInconsistent},
		{name: "conflicting recovery during removal", standard: buildCertificateObject(der), mirror: recovered, want: piv.ErrPublicKeyConflict},
		{name: "malformed certificate during removal", standard: buildCertificateObject([]byte{0x30, 1, 0}), mirror: template, want: piv.ErrMalformedPublicObject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := map[uint][]byte{}
			if tc.standard != nil {
				objects[target.standardTag] = tc.standard
			}
			if tc.mirror != nil {
				objects[target.mirrorTag] = tc.mirror
			}
			var fail uint
			card, _, _ := safeNetCertificateMutationCard(t, objects, &fail)
			adapter := NewAdapter()
			for _, change := range []func(*adapters.Session, piv.Slot, []byte) (bool, error){adapter.CertificateChangeNeeded, adapter.ApplyCertificateChange} {
				if changed, err := change(retiredCertificateTestSession(card), target.slot, tc.der); changed || !errors.Is(err, tc.want) {
					t.Fatalf("change = %t, %v, want %v", changed, err, tc.want)
				}
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}

func TestSafeNetRetiredCertificateRequiresFusionReader(t *testing.T) {
	card := new(importValidationCard)
	session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName("SafeNet eToken 5110"))
	a := NewAdapter()
	for _, operation := range []func(*adapters.Session, piv.Slot, []byte) (bool, error){a.CertificateChangeNeeded, a.ApplyCertificateChange} {
		if changed, err := operation(session, 0x82, nil); changed || !errors.Is(err, piv.ErrUnsupportedSlot) {
			t.Fatalf("non-Fusion retired mutation = %t, %v", changed, err)
		}
	}
	if card.begins != 0 {
		t.Fatal("non-Fusion retired mutation began a transaction")
	}
}

func TestFusionRetiredCertificateContinuedReadCannotEstablishAbsence(t *testing.T) {
	der, _, template, _ := retiredCertificateTestMaterial(t)
	target := retiredCertificateTestTarget(t, 0x82)
	for _, status := range []uint16{0x6A82, 0x6A80, 0x6A88} {
		t.Run(fmt.Sprintf("%04X", status), func(t *testing.T) {
			var fail uint
			card, _, _ := safeNetCertificateMutationCard(t, map[uint][]byte{target.mirrorTag: template}, &fail)
			transport := &mutationFaultCard{Card: card}
			transport.intercept = func(raw []byte) ([]byte, error, bool) {
				if raw[1] == 0xC0 {
					return emulator.BuildResponse(nil, status), nil, true
				}
				if isReadObject(raw, target.standardTag) {
					return emulator.BuildResponse(nil, 0x6101), nil, true
				}
				return nil, nil, false
			}
			a := NewAdapter()
			changed, err := a.ApplyCertificateChange(retiredCertificateTestSession(transport), target.slot, der)
			if changed || !errors.Is(err, iso7816.StatusError(status)) || !errors.Is(err, adapters.ErrCertificateKeyRead) {
				t.Fatalf("continuation failure = %t, %v", changed, err)
			}
			requireNoSafeNetCertificateWrite(t, card)
		})
	}
}

func TestFusionRetiredCertificateRequiresManagementAuthentication(t *testing.T) {
	der, _, template, _ := retiredCertificateTestMaterial(t)
	target := retiredCertificateTestTarget(t, 0x95)
	var fail uint
	card, _, writes := safeNetCertificateMutationCard(t, map[uint][]byte{target.mirrorTag: template}, &fail)
	transport := &mutationFaultCard{Card: card}
	transport.intercept = func(raw []byte) ([]byte, error, bool) {
		if raw[1] == 0x87 {
			return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil, true
		}
		return nil, nil, false
	}
	changed, err := NewAdapter().ApplyCertificateChange(retiredCertificateTestSession(transport), target.slot, der)
	requireSafeNetOutcome(t, err, piv.OperationPutCertificate, "authentication", piv.NotSent)
	if changed || !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) || len(*writes) != 0 {
		t.Fatalf("unauthenticated change = %t, %v; writes = %X", changed, err, *writes)
	}
}

func TestFusionRetiredCertificateRecoveryStopsBeforeStandardChange(t *testing.T) {
	der, _, template, key := retiredCertificateTestMaterial(t)
	target := retiredCertificateTestTarget(t, 0x82)
	var fail uint
	t.Run("installation requires successful preservation", func(t *testing.T) {
		objects := map[uint][]byte{target.standardTag: template}
		card, _, writes := safeNetCertificateMutationCard(t, objects, &fail)
		transport := &safeNetIgnoredObjectWrite{Card: card, query: iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(target.mirrorTag))}
		// The wrapper must attest to the replies it returns for this test.
		direct := &mutationFaultCard{Card: card, intercept: func(raw []byte) ([]byte, error, bool) {
			if raw[1] == 0xDB {
				reply, err := transport.Transmit(raw)
				return reply, err, true
			}
			return nil, nil, false
		}}
		changed, err := NewAdapter().ApplyCertificateChange(retiredCertificateTestSession(direct), target.slot, der)
		result := requireSafeNetOutcome(t, err, piv.OperationPutCertificate, "verify preserved mirror public key", piv.Unknown)
		if changed || len(result.CertificateWrites) != 0 || transport.ignored != 1 || len(*writes) != 0 ||
			!bytes.Equal(objects[target.standardTag], template) {
			t.Fatalf("failed preservation changed the standard template: %v", err)
		}
	})
	t.Run("removal can resume after recovery read fails", func(t *testing.T) {
		old := buildCertificateObject(der)
		objects := map[uint][]byte{target.standardTag: old}
		card, _, writes := safeNetCertificateMutationCard(t, objects, &fail)
		transport := &mutationFaultCard{Card: card}
		transport.intercept = func(raw []byte) ([]byte, error, bool) {
			if raw[1] == 0xC0 {
				return emulator.BuildResponse(nil, 0x6A88), nil, true
			}
			if len(*writes) == 1 && isReadObject(raw, target.standardTag) {
				return emulator.BuildResponse(nil, 0x6101), nil, true
			}
			return nil, nil, false
		}
		a := NewAdapter()
		changed, err := a.ApplyCertificateChange(retiredCertificateTestSession(transport), target.slot, nil)
		requireSafeNetOutcome(t, err, piv.OperationDeleteCertificate, "verify preserved mirror public key", piv.Unknown)
		if changed || !iso7816.IsStatus(err, 0x6A88) || !slices.Equal(*writes, []uint{target.mirrorTag}) ||
			!bytes.Equal(objects[target.standardTag], old) {
			t.Fatalf("failed recovery read changed the certificate: %v", err)
		}
		requireSafeNetMirrorKey(t, objects[target.mirrorTag], key, true)
		*writes = nil
		enqueueManagementAuthenticate(card)
		changed, err = a.ApplyCertificateChange(retiredCertificateTestSession(card), target.slot, nil)
		if !changed || err != nil || !slices.Equal(*writes, []uint{target.standardTag}) {
			t.Fatalf("removal after inspected recovery = %t, %v; writes = %X", changed, err, *writes)
		}
	})
}

func TestFusionRetiredCertificateWriteOutcomes(t *testing.T) {
	der, _, template, _ := retiredCertificateTestMaterial(t)
	target := retiredCertificateTestTarget(t, 0x83)
	interrupted := errors.New("test certificate response lost")
	cleanup := errors.New("test certificate transaction cleanup")
	for _, tc := range []struct {
		name    string
		cause   error
		stage   string
		outcome piv.Outcome
	}{
		{"lost final response", interrupted, adapters.StageWriteCertificate, piv.Unknown},
		{"failed write continuation", iso7816.StatusError(0x6A88), adapters.StageWriteCertificate, piv.Unknown},
		{"verified write and failed transaction cleanup", cleanup, "end", piv.Applied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := map[uint][]byte{target.mirrorTag: template}
			var fail uint
			card, _, writes := safeNetCertificateMutationCard(t, objects, &fail)
			transport := &mutationFaultCard{Card: card}
			if tc.cause == cleanup {
				transport.endErr = cleanup
			} else {
				transport.intercept = func(raw []byte) ([]byte, error, bool) {
					switch {
					case raw[1] == 0xDB && raw[0]&0x10 == 0:
						if _, err := card.Transmit(raw); err != nil {
							t.Fatal(err)
						}
						if tc.cause == interrupted {
							return nil, interrupted, true
						}
						return emulator.BuildResponse(nil, 0x6101), nil, true
					case raw[1] == 0xC0:
						return emulator.BuildResponse(nil, 0x6A88), nil, true
					}
					return nil, nil, false
				}
			}
			a := NewAdapter()
			changed, err := a.ApplyCertificateChange(retiredCertificateTestSession(transport), target.slot, der)
			result := requireSafeNetOutcome(t, err, piv.OperationPutCertificate, tc.stage, tc.outcome)
			if !errors.Is(err, tc.cause) || changed != (tc.outcome == piv.Applied) ||
				!slices.Equal(result.CertificateWrites, []piv.CertificateWriteEvidence{{Slot: target.slot, Object: target.standardTag}}) ||
				!slices.Equal(*writes, []uint{target.standardTag}) || !bytes.Equal(objects[target.standardTag], buildCertificateObject(der)) {
				t.Fatalf("unexpected write result = %t, %v; evidence = %+v; writes = %X", changed, err, result.CertificateWrites, *writes)
			}
			if tc.outcome == piv.Unknown {
				var partial *adapters.SlotMutationError
				if !errors.As(err, &partial) || !partial.CertificateWriteAttempted || partial.PrivateKeyMayHaveChanged {
					t.Fatalf("missing uncertainty about the certificate write: %v", err)
				}
			}
		})
	}
}

func TestFusionRetiredCertificateClearRequiresDirectAbsence(t *testing.T) {
	der, _, _, key := retiredCertificateTestMaterial(t)
	target := retiredCertificateTestTarget(t, 0x95)
	for _, status := range []uint16{0x6A82, 0x6A80, 0x6A88} {
		for _, continued := range []bool{false, true} {
			t.Run(fmt.Sprintf("%04X/continued=%t", status, continued), func(t *testing.T) {
				objects := map[uint][]byte{target.standardTag: buildCertificateObject(der)}
				var fail uint
				card, _, writes := safeNetCertificateMutationCard(t, objects, &fail)
				transport := &mutationFaultCard{Card: card}
				cleared := false
				transport.intercept = func(raw []byte) ([]byte, error, bool) {
					if raw[1] == 0xC0 {
						return emulator.BuildResponse(nil, status), nil, true
					}
					if cleared && isReadObject(raw, target.standardTag) {
						if continued {
							return emulator.BuildResponse(nil, 0x6101), nil, true
						}
						return emulator.BuildResponse(nil, status), nil, true
					}
					if raw[1] == 0xDB && len(*writes) == 1 {
						cleared = true
						delete(objects, target.standardTag)
						return emulator.BuildResponse(nil, status), nil, true
					}
					return nil, nil, false
				}
				changed, err := NewAdapter().ApplyCertificateChange(retiredCertificateTestSession(transport), target.slot, nil)
				if continued {
					requireSafeNetOutcome(t, err, piv.OperationDeleteCertificate, "verify cleared object", piv.Unknown)
				}
				if changed == continued || (err != nil) != continued || !cleared ||
					!slices.Equal(*writes, []uint{target.mirrorTag}) {
					t.Fatalf("clear = %t, %v, sent clear: %t, writes = %X", changed, err, cleared, *writes)
				}
				requireSafeNetMirrorKey(t, objects[target.mirrorTag], key, true)
			})
		}
	}
}
