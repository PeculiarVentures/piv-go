package sim_test

import (
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionRejectsExtendedRSASignature(t *testing.T) {
	image := testImage(t, "fusion-public@1")
	kit, err := sim.NewTestCredentials(image)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := sim.Create(t.Context(), store.NewMemory(), "fusion-extended-rsa", image, kit)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dev.Connect()
	if err != nil {
		t.Fatal(err)
	}
	client := piv.NewClient(conn)
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Authenticate(piv.AlgRSA3072, piv.SlotKeyManagement, make([]byte, 384)); !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatalf("extended signature error = %v", err)
	}
	if !errors.Is(dev.Problems(), sim.ErrUnmodeled) {
		t.Fatalf("device problems = %v", dev.Problems())
	}
}
