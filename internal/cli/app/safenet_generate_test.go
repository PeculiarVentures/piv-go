package app

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/piv"
)

// unresponsiveCard loses every response, as the tested Fusion did for the
// first read after a lost generation response.
type unresponsiveCard struct{ piv.Card }

func (unresponsiveCard) Transmit([]byte) ([]byte, error) { return nil, sim.ErrTransport }

func TestKeyGenerateChecksFusionAfterLostResponse(t *testing.T) {
	previous := lostGenerationRetryDelay
	lostGenerationRetryDelay = 0
	t.Cleanup(func() { lostGenerationRetryDelay = previous })

	const slot = piv.SlotKeyManagement
	for _, tc := range []struct {
		name         string
		fault        sim.FaultPoint
		unresponsive int // Connections after the first that lose every response.
		connections  int
		found        bool
		committed    bool
	}{
		{name: "key created", fault: sim.FaultDropAfterCommit, connections: 2, found: true, committed: true},
		{name: "first read fails", fault: sim.FaultDropAfterCommit, unresponsive: 1, connections: 3, found: true, committed: true},
		{name: "card stays unresponsive", fault: sim.FaultDropAfterCommit, unresponsive: 3, connections: 4, committed: true},
		{name: "no key created", fault: sim.FaultAbortBeforeCommit, connections: 2},
		{name: "command not sent", fault: sim.FaultRejectBefore, connections: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image, err := catalog.Builtin().Image("fusion-public@1")
			if err != nil {
				t.Fatal(err)
			}
			credentials, err := sim.NewTestCredentials(image)
			if err != nil {
				t.Fatal(err)
			}
			device, err := sim.Create(t.Context(), store.NewMemory(), "fusion-lost-generation", image, credentials)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = device.Close() })
			if err := device.InjectFault(sim.Fault{Class: sim.CommandGenerateKey, Point: tc.fault, Occurrence: 1}); err != nil {
				t.Fatal(err)
			}
			reader := device.Info().ReaderName
			connections := 0
			connect := func() piv.Card {
				conn, err := device.Connect()
				if err != nil {
					t.Fatal(err)
				}
				connections++
				if connections > 1 && connections <= 1+tc.unresponsive {
					return unresponsiveCard{conn}
				}
				return conn
			}
			targets := NewTargetResolver(mutationTestCardContextFactory{builders: map[string]func() piv.Card{reader: connect}}, nil, strings.NewReader(""), nil)
			service := NewMutationService(targets, nil, strings.NewReader(hex.EncodeToString(credentials.MGM())+"\n"), nil)

			_, err = service.KeyGenerate(context.Background(), KeyGenerateRequest{
				Global: GlobalOptions{Reader: reader, NonInteractive: true}, Slot: slot,
				Algorithm: piv.AlgRSA2048, AlgorithmName: "rsa2048",
				ManagementKey: SecretRequest{Label: "management key", ReadFromStdin: true},
			})
			var mutation *adapters.SlotMutationError
			if !errors.Is(err, sim.ErrTransport) || !errors.As(err, &mutation) || mutation.Stage != adapters.StageGenerateKey {
				t.Fatalf("generation error = %v", err)
			}
			mapped := (&ErrorMapper{}).Map(err)
			if mapped.Code != "partial-failure" || mapped.ExitCode != 7 ||
				strings.Contains(mapped.Message, "public key is not on the card") != tc.found ||
				strings.Contains(mapped.Hint, "piv key delete 9d") != tc.found {
				t.Fatalf("mapped error = %+v", mapped)
			}
			if connections != tc.connections {
				t.Fatalf("connections = %d, want %d", connections, tc.connections)
			}

			conn, err := device.Connect()
			if err != nil {
				t.Fatal(err)
			}
			session := adapters.NewSession(piv.NewClient(conn), adapters.WithReaderName(reader))
			for algorithm, want := range map[byte]bool{piv.AlgRSA2048: tc.committed, piv.AlgECCP256: false} {
				if got, err := safenet.NewAdapter().FusionHasGeneratedKey(session, slot, algorithm); err != nil || got != want {
					t.Fatalf("generated key %02X = %t, %v, want %t", algorithm, got, err, want)
				}
			}
			generations := 0
			for _, event := range device.Events() {
				if event.Class == sim.CommandGenerateKey {
					generations++
				}
			}
			if generations != 1 {
				t.Fatalf("sent %d generation commands, want 1", generations)
			}
		})
	}
}
