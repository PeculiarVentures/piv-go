package safenet

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionRetiredCertificateRejectsUnattestedSuccessfulWrite(t *testing.T) {
	der, _, template, key := retiredCertificateTestMaterial(t)
	target := retiredCertificateTestTarget(t, 0x83)
	for _, tc := range []struct {
		name             string
		stage            string
		initialTag       uint
		writeTag         uint
		certificateWrite bool
	}{
		{"preservation", "preserve mirror public key", target.standardTag, target.mirrorTag, false},
		{"installation", adapters.StageWriteCertificate, target.mirrorTag, target.standardTag, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := map[uint][]byte{tc.initialTag: template}
			var fail uint
			card, _, writes := safeNetCertificateMutationCard(t, objects, &fail)
			direct := true
			var unattestedAt int
			transport := &mutationFaultCard{Card: card, direct: func() bool { return direct }}
			transport.intercept = func(raw []byte) ([]byte, error, bool) {
				direct = true
				if unattestedAt == 0 && isPutDataCommand(raw) && raw[0]&0x10 == 0 {
					// The emulator commits the write and returns 9000. Only the
					// final response to this write lacks transport attestation.
					direct = false
					unattestedAt = len(card.TransmittedCommands) + 1
				}
				return nil, nil, false
			}
			changed, err := NewAdapter().ApplyCertificateChange(retiredCertificateTestSession(transport), target.slot, der)
			result := requireSafeNetOutcome(t, err, piv.OperationPutCertificate, tc.stage, piv.Unknown)
			if changed || unattestedAt == 0 || len(card.TransmittedCommands) != unattestedAt || !slices.Equal(*writes, []uint{tc.writeTag}) {
				t.Fatalf("unattested write did not stop the transaction: changed=%t, writes=%X, error=%v", changed, *writes, err)
			}
			var expectedEvidence []piv.CertificateWriteEvidence
			if tc.certificateWrite {
				expectedEvidence = []piv.CertificateWriteEvidence{{Slot: target.slot, Object: target.standardTag}}
				if !bytes.Equal(objects[target.standardTag], buildCertificateObject(der)) {
					t.Fatal("expected the emulator to commit the unverified certificate")
				}
			} else {
				requireSafeNetMirrorKey(t, objects[target.mirrorTag], key, false)
			}
			var partial *adapters.SlotMutationError
			if !slices.Equal(result.CertificateWrites, expectedEvidence) || !errors.As(err, &partial) ||
				partial.CertificateWriteAttempted != tc.certificateWrite || partial.PrivateKeyMayHaveChanged {
				t.Fatalf("wrong mutation evidence: certificate writes=%+v, error=%v", result.CertificateWrites, err)
			}
		})
	}
}

func TestFusionRetiredCertificateMirrorPreservationRole(t *testing.T) {
	der, _, template, _ := retiredCertificateTestMaterial(t)
	target := retiredCertificateTestTarget(t, 0x95)
	for _, tc := range []struct {
		name     string
		id       string
		standard []byte
		der      []byte
		aliases  map[uint]uint
		want     operation.Outcome
	}{
		{
			name: "installation preparation", id: piv.OperationPutCertificate, standard: template, der: der,
			want: operation.Unknown,
		},
		{
			name: "shared removal target", id: piv.OperationDeleteCertificate, standard: buildCertificateObject(der),
			aliases: map[uint]uint{target.mirrorTag: target.standardTag}, want: operation.Refused,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := map[uint][]byte{target.standardTag: tc.standard}
			fail := target.mirrorTag
			card, _, writes := safeNetCertificateMutationCardWithAliases(t, objects, &fail, tc.aliases)
			session := retiredCertificateTestSession(card)
			outer := operation.New("classify test card refusal")
			// The fixture declines the mirror write before changing storage.
			// This test-only rule identifies that refusal if it was a target.
			outer.QualifyRefusal(func(reply operation.CommandEvidence) bool {
				return reply.Header == [4]byte{0, 0xDB, 0x3F, 0xFF} && reply.Status == iso7816.SwSecurityNotSatisfied &&
					reply.Step.Object == target.mirrorTag && reply.Step.Slot == byte(target.slot)
			})
			session.Client = operationbridge.WithOperation(session.Client, outer)
			changed, err := NewAdapter().ApplyCertificateChange(session, target.slot, tc.der)
			requireSafeNetOutcome(t, err, tc.id, "preserve mirror public key", piv.Unknown)
			if changed || !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) || !slices.Equal(*writes, []uint{target.mirrorTag}) ||
				!bytes.Equal(objects[target.standardTag], tc.standard) {
				t.Fatalf("unexpected preservation failure: changed=%t, writes=%X, error=%v", changed, *writes, err)
			}
			if got := outer.Result().Outcome; got != tc.want {
				t.Fatalf("preservation refusal outcome = %v, want %v", got, tc.want)
			}
		})
	}
}
