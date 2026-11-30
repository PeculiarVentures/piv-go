package app

import (
	"context"
	"crypto"
	"io"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestStandardCertificateDeletionRequiresIndependentPublicKey(t *testing.T) {
	der := mustTestCertificate(t)
	for _, tc := range []struct {
		name, code string
		data       []byte
		status     uint16
	}{
		{"sole certificate", "unsupported-capability", certificateTestObject(der), iso7816.SwSuccess},
		{"historical mixed object", "unsupported-capability", testMixedCertificateObject(t, der), iso7816.SwSuccess},
		{"historical opaque certificate", "unsupported-capability", certificateTestObject([]byte{0x30, 0x00}), iso7816.SwSuccess},
		{"access denied", "authentication-failed", nil, iso7816.SwSecurityNotSatisfied},
		{"confirmed absence", "", nil, iso7816.SwFileNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "Standard Token")
			options.Adapter = "standard"
			card.SetResponse(0xCB, tc.data, tc.status)
			card.SetSuccessResponse(0xDB, nil)
			response, err := service.CertDelete(context.Background(), DeleteRequest{Global: options, Slot: piv.SlotSignature, Yes: true})
			if tc.code == "" {
				result, ok := response.Result.(MutationResult)
				if err != nil || !ok || result.Changed {
					t.Fatalf("confirmed absence = %+v, %v", response.Result, err)
				}
			} else {
				mapped := (&ErrorMapper{}).Map(err)
				if mapped == nil || mapped.Code != tc.code {
					t.Fatalf("CertDelete error = %+v, want %s", mapped, tc.code)
				}
				if tc.code == "unsupported-capability" && (!strings.Contains(mapped.Message, "preserve the slot public key") ||
					!strings.Contains(mapped.Hint, "--adapter")) {
					t.Fatalf("missing preservation error details: %+v", mapped)
				}
			}
			if hasAPDU(card.Card, 0x87) || hasAPDU(card.Card, 0xDB) {
				t.Fatal("standard certificate deletion authenticated or wrote")
			}
			requireCertificateObjectReads(t, card.Card, 1, piv.ObjectCertDigitalSig)
			card.requireClosed(t, 1)
		})
	}
}

func TestCertificateDeletionUsesIndependentNativePublicKey(t *testing.T) {
	card, service, options := newCertificateMutationTestService(t, "Standard Token")
	der := mustTestCertificate(t)
	registerNativeCertificateInspector(t, service, der)
	card.SetSuccessResponse(0xCB, certificateTestObject(der))
	card.SetSuccessResponse(0xDB, nil)
	response, err := service.CertDelete(context.Background(), DeleteRequest{Global: options, Slot: piv.SlotSignature, Yes: true})
	result, ok := response.Result.(MutationResult)
	if err != nil || !ok || !result.Changed {
		t.Fatalf("CertDelete = %+v, %v", response.Result, err)
	}
	if hasAPDU(card.Card, 0x87) || countINS(card.TransmittedCommands, 0xDB) != 1 {
		t.Fatal("certificate deletion must clear only the standard certificate object")
	}
	requireCertificateObjectReads(t, card.Card, 2, piv.ObjectCertDigitalSig)
	card.requireClosed(t, 2)
}

func TestCertificateDeletionRechecksNativeEvidenceAfterConfirmation(t *testing.T) {
	card, service, options := newCertificateMutationTestService(t, "Standard Token")
	der := mustTestCertificate(t)
	adapter := registerNativeCertificateInspector(t, service, der)
	card.SetSuccessResponse(0xCB, certificateTestObject(der))
	options.NonInteractive = false
	service.planner = NewOperationPlanner(mutationInput(func() string {
		requireCompletedPreflight(t, card)
		adapter.key = nil
		return "yes\n"
	}), io.Discard)

	response, err := service.CertDelete(context.Background(), DeleteRequest{Global: options, Slot: piv.SlotSignature})
	if mapped := (&ErrorMapper{}).Map(err); mapped == nil || mapped.Code != "unsupported-capability" || response.Result != nil {
		t.Fatalf("certificate deletion without current native evidence = %+v, %v", response.Result, err)
	}
	if hasAPDU(card.Card, 0x87) || hasAPDU(card.Card, 0xDB) {
		t.Fatal("certificate deletion authenticated or wrote using stale native evidence")
	}
	requireCertificateObjectReads(t, card.Card, 2, piv.ObjectCertDigitalSig)
	card.requireClosed(t, 2)
}

type nativeCertificateDeletionInspector struct {
	fakeAdapter
	key crypto.PublicKey
}

func (a nativeCertificateDeletionInspector) MatchReader(reader string) bool {
	return reader == "Standard Token"
}

func (a nativeCertificateDeletionInspector) DescribeSlot(session *adapters.Session, slot piv.Slot) (adapters.SlotDescription, error) {
	description, err := adapterslots.DescribeSlotWithSession(session, nil, slot)
	if err == nil && description.KeyError == nil {
		description.SetKeyState(adapters.SlotStatePresent, nil)
		description.PublicKey = a.key
		description.PublicKeySource = adapters.PublicKeySourceMetadata
	}
	return description, err
}

func registerNativeCertificateInspector(t *testing.T, service *MutationService, der []byte) *nativeCertificateDeletionInspector {
	t.Helper()
	key, err := piv.CertificatePublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	adapter := &nativeCertificateDeletionInspector{fakeAdapter: fakeAdapter{name: "native-certificate-test"}, key: key}
	service.targets.registry.Register(adapter)
	return adapter
}
