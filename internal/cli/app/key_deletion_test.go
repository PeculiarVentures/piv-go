package app

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestKeyDeleteCannotPromotePublicCleanupAfterConfirmation(t *testing.T) {
	const env = "PIV_TEST_KEY_DELETE_CONFIRMATION_MGM"
	t.Setenv(env, "01020304050607080102030405060708")
	card, service, options := newCertificateMutationTestService(t, "YubiKey Test")
	cert := mustTestCertificate(t)
	stubCertificateObjects(card.Card, map[uint][]byte{piv.ObjectCertDigitalSig: certificateTestObject(cert)})
	card.SetResponse(0xF7, nil, iso7816.SwReferencedDataNotFound)
	options.NonInteractive = false
	service.planner = NewOperationPlanner(mutationInput(func() string {
		requireCompletedPreflight(t, card)
		stubMatchingCertificateMetadata(t, card.Card, cert)
		return "yes\n"
	}), io.Discard)
	card.SetSuccessResponse(0xFD, []byte{5, 7, 4})
	card.SetSuccessResponse(0xDB, nil)
	card.SetSuccessResponse(0xF6, nil)
	result, err := service.KeyDelete(context.Background(), DeleteRequest{Global: options, Slot: piv.SlotSignature}, SecretRequest{EnvVar: env})
	if !errors.Is(err, adapters.ErrKeyDeletionPlanChanged) || result.Result != nil {
		t.Fatalf("public cleanup authorized private deletion: %+v, %v", result.Result, err)
	}
	if hasAPDU(card.Card, 0x87) || hasAPDU(card.Card, 0xDB) || hasAPDU(card.Card, 0xF6) || hasAPDU(card.Card, 0x47) {
		t.Fatalf("slot changed after prompt: APDUs %X", card.TransmittedCommands)
	}
	requireCertificateObjectReads(t, card.Card, 1, piv.ObjectCertDigitalSig)
	card.requireClosed(t, 2)
}

func TestSafeNetKeyDeleteReportsVendorStrategy(t *testing.T) {
	const env = "PIV_TEST_KEY_DELETE_STRATEGY_MGM"
	t.Setenv(env, "01020304050607080102030405060708")
	for _, phase := range []string{"preview", "apply"} {
		t.Run(phase, func(t *testing.T) {
			card, service, options := newCertificateMutationTestService(t, "SafeNet Fusion Test")
			stubSafeNetResetSlotPreflight(t, card.Card)
			enqueueManagementAuthPair(card.Card, 1)
			card.SetSuccessResponse(0xDB, nil)
			response, err := service.KeyDelete(context.Background(), DeleteRequest{
				Global: options, Slot: piv.SlotSignature, DryRun: phase == "preview", Yes: true,
			}, SecretRequest{EnvVar: env})
			result, ok := response.Result.(MutationResult)
			if err != nil || !ok {
				t.Fatalf("KeyDelete = %+v, %v", response.Result, err)
			}
			if phase == "preview" {
				if result.Changed || result.DeletionPlan == nil || result.DeletionPlan.Strategy != adapters.KeyDeletionVendorReset ||
					result.DeletionPlan.PrivateKeyState != adapters.SlotStateUnknown || !strings.Contains(strings.Join(result.Plan.Effects, " "), "vendor slot reset") ||
					hasAPDU(card.Card, 0x87) || hasAPDU(card.Card, 0xDB) {
					t.Fatalf("vendor reset preview = %+v", result)
				}
				card.requireClosed(t, 1)
				return
			}
			if !result.Changed || result.Deletion == nil || result.Deletion.Strategy != adapters.KeyDeletionVendorReset ||
				result.Deletion.Outcome != adapters.KeyDeletionPhysical || result.Deletion.PrivateKeyState != adapters.SlotStateAbsent ||
				countINS(card.TransmittedCommands, 0x87) != 2 || countINS(card.TransmittedCommands, 0xDB) != 3 {
				t.Fatalf("vendor reset result = %+v", result)
			}
			card.requireClosed(t, 2)
		})
	}
}
