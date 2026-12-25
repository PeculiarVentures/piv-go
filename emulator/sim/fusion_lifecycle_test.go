package sim_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const fusionCardAuthGeneration = 0xff900e

func TestFusionInitializeToken(t *testing.T) {
	image := testImage(t, "fusion-public@1")
	image.Cells["slot9e-cert"] = catalog.CellSpec{ArtifactID: "certificate-synthetic@1"}
	image.Cells["slot9c-cert"] = catalog.CellSpec{ArtifactID: "certificate-synthetic@1"}
	image.FusionGeneration = map[uint]catalog.FusionGenerationState{
		fusionCardAuthGeneration: {PrivatePresent: true, PublicPresent: true},
		0xff900c:                 {PrivatePresent: true, PublicPresent: true},
		0xff9010:                 {PrivatePresent: true, PublicPresent: true},
	}
	repo := store.NewMemory()
	dev, kit := createTestCardFromSpec(t, repo, "fusion-init", image)
	client, rt, _ := selectTestCard(t, dev)
	adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(rt.Session)
	result, err := rt.Adapter.(*safenet.Adapter).InitializeToken(rt.Session, adapters.InitializeTokenParams{
		ClearContainers: true, ProvisionIdentity: true, InitializedAt: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantSteps := []string{"select-piv", "enumerate-structure", "authenticate-management", "provision-identity", "clear-containers"}
	if !result.ManagementAuthenticated || !slices.Equal(result.Steps, wantSteps) {
		t.Fatalf("initialization steps = %v", result.Steps)
	}
	wantFirst := []string{"FF900E/7F48", "FF900E/7F49", "FFF301/53"}
	if len(result.ContainersCleared) < len(wantFirst) || !slices.Equal(result.ContainersCleared[:len(wantFirst)], wantFirst) {
		t.Fatalf("Card Authentication clear = %v", result.ContainersCleared)
	}
	for _, object := range []string{"FF900C/7F48", "FF900C/7F49", "FF9010/7F48", "FF9010/7F49", "FFF30A/53"} {
		if !slices.Contains(result.ContainersCleared, object) {
			t.Fatalf("initialization missed %s", object)
		}
	}
	assertFusionObjectPair(t, client, piv.ObjectCHUID, 0xfff302, true)
	assertFusionObjectPair(t, client, piv.ObjectCertCardAuth, 0xfff301, false)
	assertFusionObjectPair(t, client, piv.ObjectCertDigitalSig, 0xfff30a, false)
	saved := readSavedFusion(t, dev, repo, "fusion-init")
	if len(saved.Current.FusionGeneration) != 0 || len(saved.Initial.FusionGeneration) != 3 {
		t.Fatal("initialization did not clear the persisted generation objects independently of the image")
	}
}

func TestFusionResetSlotPersistsPartialClear(t *testing.T) {
	for _, fault := range []bool{false, true} {
		name := "complete"
		if fault {
			name = "partial"
		}
		t.Run(name, func(t *testing.T) {
			image := testImage(t, "fusion-public@1")
			image.Cells["slot9e-cert"] = catalog.CellSpec{ArtifactID: "certificate-synthetic@1"}
			image.FusionGeneration = map[uint]catalog.FusionGenerationState{
				fusionCardAuthGeneration: {PrivatePresent: true, PublicPresent: true},
				0xff900a:                 {PrivatePresent: true, PublicPresent: true},
			}
			repo := store.NewMemory()
			dev, kit := createTestCardFromSpec(t, repo, "fusion-reset", image)
			client, rt, _ := selectTestCard(t, dev)
			adapter := rt.Adapter.(*safenet.Adapter)
			if err := client.PutData(fusionCardAuthGeneration, iso7816.EncodeTLV(0x7f48, nil)); !iso7816.IsStatus(err, 0x6982) {
				t.Fatalf("unauthenticated generation clear = %v", err)
			}
			adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(rt.Session)
			if err := rt.Session.AuthenticateManagementKey(adapter); err != nil {
				t.Fatal(err)
			}
			if err := client.PutData(fusionCardAuthGeneration, iso7816.EncodeTLV(0x7f48, []byte{1})); !iso7816.IsStatus(err, 0x6a80) {
				t.Fatalf("generation import = %v", err)
			}
			if fault {
				// The SDK clears the standard and mirror objects, then 7F48 and 7F49.
				if err := dev.InjectFault(sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultRejectBefore, Occurrence: 4}); err != nil {
					t.Fatal(err)
				}
			}
			result, err := adapter.ResetSlotWithResult(rt.Session, piv.SlotCardAuth)
			if fault {
				var partial *adapters.SlotMutationError
				if !errors.As(err, &partial) || partial.Stage != "clear generation public object" || !partial.PrivateKeyMayHaveChanged {
					t.Fatalf("slot reset error = %v", err)
				}
			} else if err != nil || result.Outcome != adapters.KeyDeletionPhysical {
				t.Fatalf("slot reset = %+v, %v", result, err)
			}
			assertFusionObjectPair(t, client, piv.ObjectCertCardAuth, 0xfff301, false)
			saved := readSavedFusion(t, dev, repo, "fusion-reset")
			want := catalog.FusionGenerationState{PublicPresent: fault}
			if got := saved.Current.FusionGeneration[fusionCardAuthGeneration].FusionGenerationState; got != want {
				t.Fatalf("generation object after reset = %+v, want %+v", got, want)
			}
			if saved.Current.FusionGeneration[0xff900a].FusionGenerationState != image.FusionGeneration[0xff900a] {
				t.Fatal("reset changed another slot")
			}
			if fault {
				dev = reopenTestCard(t, repo, "fusion-reset")
				_, rt, _ = selectTestCard(t, dev)
				adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(rt.Session)
				result, err := adapter.ResetSlotWithResult(rt.Session, piv.SlotCardAuth)
				if err != nil || result.Outcome != adapters.KeyDeletionPhysical {
					t.Fatalf("resumed slot reset = %+v, %v", result, err)
				}
				saved = readSavedFusion(t, dev, repo, "fusion-reset")
				if _, present := saved.Current.FusionGeneration[fusionCardAuthGeneration]; present {
					t.Fatal("resumed slot reset left a generation object")
				}
			}
		})
	}
}

func readSavedFusion(t *testing.T, dev *sim.Device, repo store.Repository, id string) state.Snapshot {
	t.Helper()
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	lease, err := repo.Open(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lease.Close(); err != nil {
			t.Error(err)
		}
	}()
	_, raw, err := lease.Load()
	if err != nil {
		t.Fatal(err)
	}
	saved, _, err := state.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return saved
}
