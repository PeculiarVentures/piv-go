package yubikey

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type certificateRecoveryCard struct {
	*emulator.Card
	begins int
	ends   int
}

func (c *certificateRecoveryCard) Begin() error {
	c.begins++
	return c.Card.Begin()
}

func (c *certificateRecoveryCard) End() error {
	c.ends++
	return c.Card.End()
}

func TestYubiKeyCertificateReplacementMemoryFailure(t *testing.T) {
	const objectTag = piv.ObjectCertDigitalSig
	newDER := replacementTestCertificate(t, 2)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(replacementTestCertificate(t, 1)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	fields := iso7816.EncodeTLV(0x70, compressed.Bytes())
	fields = append(fields, iso7816.EncodeTLV(0x71, []byte{1})...)
	oldObject := iso7816.EncodeTLV(0x53, append(fields, iso7816.EncodeTLV(0xFE, nil)...))
	emptyObject := iso7816.EncodeTLV(0x53, nil)
	unexpected := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, newDER))
	for _, tc := range []struct {
		name           string
		replaceObject  bool
		newObject      []byte
		oldMismatch    bool
		fallback       bool
		transport      bool
		readContinued  bool
		writeContinued bool
		readError      uint16
		restoreError   uint16
		restoreApplied bool
		ignoreRestore  bool
		want           adapters.CertificateReplacementOutcome
		wantAttempts   int
		wantCause      bool
	}{
		{name: "preserved", want: adapters.CertificatePreviousPreserved, wantAttempts: 1},
		{name: "missing then restored", replaceObject: true, want: adapters.CertificatePreviousRestored, wantAttempts: 2},
		{name: "empty TLV then restored", replaceObject: true, newObject: emptyObject, want: adapters.CertificatePreviousRestored, wantAttempts: 2},
		{name: "restore rejected", replaceObject: true, restoreError: iso7816.SwMemoryFailure, want: adapters.CertificateReplacementAbsent, wantAttempts: 2, wantCause: true},
		{name: "restore applied with an error response", replaceObject: true, restoreError: iso7816.SwUnknown, restoreApplied: true, want: adapters.CertificatePreviousRestored, wantAttempts: 2, wantCause: true},
		{name: "restore ignored", replaceObject: true, ignoreRestore: true, want: adapters.CertificateReplacementAbsent, wantAttempts: 2, wantCause: true},
		{name: "readback fails", readError: iso7816.SwSecurityNotSatisfied, want: adapters.CertificateReplacementUnknown, wantAttempts: 1, wantCause: true},
		{name: "read continuation not-found is not proof of absence", replaceObject: true, readContinued: true, want: adapters.CertificateReplacementUnknown, wantAttempts: 1, wantCause: true},
		{name: "write continuation status cannot authorize restoration", replaceObject: true, writeContinued: true, wantAttempts: 1},
		{name: "unexpected object left alone", replaceObject: true, newObject: unexpected, want: adapters.CertificateReplacementUnknown, wantAttempts: 1},
		{name: "stale certificate not restored", oldMismatch: true, replaceObject: true, want: adapters.CertificateReplacementAbsent, wantAttempts: 1},
		{name: "certificate-only fallback not restored", fallback: true, replaceObject: true, want: adapters.CertificateReplacementAbsent, wantAttempts: 1},
		{name: "wrapped transport status cannot authorize restoration", transport: true, replaceObject: true, wantAttempts: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := oldObject
			if tc.oldMismatch {
				original = iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, mustCreateYubiKeyTestCertificate(t)))
			}
			storage := newCertificateStorage(t, original, nil)
			a := NewAdapter()
			if tc.fallback {
				a = a.WithInstalledCertificateKeyFallback()
				storage.SetResponse(0xF7, nil, iso7816.SwInsNotSupported)
			} else {
				stubCertificateTestMetadata(t, storage.Card, newDER)
			}
			storage.beforeRead = func(card *emulator.Card) {
				if !card.InTransaction {
					t.Fatal("readback sent outside the managed transaction")
				}
			}
			storage.beforeWrite = func(tag uint, data []byte) (uint16, error) {
				if tag != objectTag {
					t.Fatalf("unexpected PUT DATA to %X", tag)
				}
				if len(storage.writes) == 1 {
					if tc.replaceObject {
						storage.objects[tag] = tc.newObject
					}
					storage.readError[tag] = tc.readError
					if tc.readContinued {
						storage.readError[tag] = 0x6100
						storage.SetResponse(0xc0, nil, iso7816.SwFileNotFound)
					}
					if tc.writeContinued {
						storage.SetResponse(0xc0, nil, iso7816.SwMemoryFailure)
						return 0x6100, nil
					}
					if tc.transport {
						return 0, iso7816.StatusError(iso7816.SwMemoryFailure)
					}
					return iso7816.SwMemoryFailure, nil
				}
				if tc.restoreApplied {
					storage.objects[tag] = data
				}
				storage.ignoreWrite[tag] = tc.ignoreRestore
				return tc.restoreError, nil
			}
			enqueueManagementAuth(storage.Card)
			card := &certificateRecoveryCard{Card: storage.Card}
			session := newYubiKeyPolicySession(storage.Card)
			session.Client = piv.NewClient(card)
			changed, err := a.ApplyCertificateChange(session, piv.SlotSignature, newDER)
			outcome := requireYubiKeyOutcome(t, err, piv.OperationPutCertificate, "", piv.Unknown)
			if len(outcome.CertificateWrites) != 1 ||
				outcome.CertificateWrites[0] != (piv.CertificateWriteEvidence{Slot: piv.SlotSignature, Object: objectTag}) {
				t.Fatalf("replacement and rollback did not preserve target evidence: %+v", outcome)
			}
			if card.begins != 1 || card.ends != 1 {
				t.Fatalf("expected one managed transaction, begins=%d ends=%d", card.begins, card.ends)
			}
			var partial *adapters.SlotMutationError
			var result *adapters.CertificateReplacementError
			if changed || !errors.As(err, &partial) || !partial.CertificateWriteAttempted ||
				partial.PrivateKeyMayHaveChanged || partial.Stage != adapters.StageWriteCertificate ||
				!iso7816.IsStatus(err, iso7816.SwMemoryFailure) || len(storage.writes) != tc.wantAttempts {
				t.Fatalf("changed=%t, err=%v, writes=%X", changed, err, storage.writes)
			}
			if errors.As(err, &result) != (tc.want != "") {
				t.Fatalf("unexpected recovery result: %v", err)
			}
			if result != nil && (result.Outcome != tc.want || (result.RecoveryError != nil) != tc.wantCause) {
				t.Fatalf("outcome=%q, recovery error=%v, want %q", result.Outcome, result.RecoveryError, tc.want)
			}
			if tc.restoreApplied && (result == nil || !iso7816.IsStatus(result.RecoveryError, tc.restoreError) ||
				!strings.Contains(err.Error(), "verified by readback after the restore command returned")) {
				t.Fatalf("expected verified restoration and separate restore command error: %v", err)
			}
			if tc.want == adapters.CertificatePreviousPreserved || tc.want == adapters.CertificatePreviousRestored {
				if !bytes.Equal(storage.objects[objectTag], original) {
					t.Fatal("previous compressed object differs from the original")
				}
			} else if tc.replaceObject && !bytes.Equal(storage.objects[objectTag], tc.newObject) {
				t.Fatal("certificate object was overwritten")
			}
		})
	}
}

func replacementTestCertificate(t *testing.T, serial int64) []byte {
	t.Helper()
	key := fixedScalarP256Key()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "PIV certificate replacement"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(3600, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
