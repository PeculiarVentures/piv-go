package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionEndClearsScopedManagementAuthorization(t *testing.T) {
	device, kit := createTestCardFromSpec(t, store.NewMemory(), "management-scope", populatedFusionSpec(t))
	conn, client := selectedCard(t, device)
	if err := conn.Begin(); err != nil {
		t.Fatal(err)
	}
	fusionImportAuthenticate(t, conn, kit.MGM())
	selectFusionAdmin(t, conn)
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	value := []byte{0x53, 1, 0x42}
	fusionImportPut(t, conn, piv.ObjectCHUID, value, iso7816.SwSuccess)
	revision := device.Info().Revision
	if err := conn.End(); err != nil {
		t.Fatal(err)
	}

	// Reselect on the same connection before another Begin can reset the scope.
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	fusionImportPut(t, conn, piv.ObjectCHUID, []byte{0x53, 0}, iso7816.SwSecurityNotSatisfied)
	if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, value) || device.Info().Revision != revision {
		t.Fatal("rejected clear changed the CHUID or published a revision")
	}
}

func TestFusionTransactionBoundaryDiscardsPendingPutData(t *testing.T) {
	for _, tc := range []struct {
		name     string
		depth    int
		begin    bool
		wantDrop bool
	}{
		{"outer begin", 0, true, true},
		{"outer end", 1, false, true},
		{"nested begin", 1, true, false},
		{"nested end", 2, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "boundary", populatedFusionSpec(t))
			conn, client := selectedCard(t, device)
			old := testReadObject(t, client, piv.ObjectCHUID)
			want := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x6b}, 320))
			frames := fusionImportPutFrames(piv.ObjectCHUID, want, true)
			depth := tc.depth
			for range depth {
				if err := conn.Begin(); err != nil {
					t.Fatal(err)
				}
			}
			fusionImportAuthenticate(t, conn, kit.MGM())
			revision := device.Info().Revision
			fusionImportExchange(t, conn, frames[0], iso7816.SwSuccess, 0)
			if device.Info().Revision != revision {
				t.Fatal("first PUT DATA frame published state")
			}
			if tc.begin {
				if err := conn.Begin(); err != nil {
					t.Fatal(err)
				}
				depth++
			} else {
				if err := conn.End(); err != nil {
					t.Fatal(err)
				}
				depth--
			}
			// Send the final frame immediately, so another APDU cannot drop the chain.
			status, wantRevision := uint16(iso7816.SwSuccess), revision+1
			if tc.wantDrop {
				status, wantRevision, want = iso7816.SwWrongData, revision, old
			}
			fusionImportExchange(t, conn, frames[1], status, 0)
			if got := testReadObject(t, client, piv.ObjectCHUID); !bytes.Equal(got, want) {
				t.Fatalf("CHUID after boundary has %d bytes, want %d and the expected contents", len(got), len(want))
			}
			if got := device.Info().Revision; got != wantRevision {
				t.Fatalf("revision after boundary = %d, want %d", got, wantRevision)
			}
			for range depth {
				if err := conn.End(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestFusionTransactionBoundariesPreserveReadContinuation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		begin bool
	}{{"begin", true}, {"end", false}} {
		t.Run(tc.name, func(t *testing.T) {
			device, _ := createTestCardFromSpec(t, store.NewMemory(), "continuation", populatedFusionSpec(t))
			conn, client := selectedCard(t, device)
			boundary := conn.Begin
			if !tc.begin {
				if err := conn.Begin(); err != nil {
					t.Fatal(err)
				}
				boundary = conn.End
			}
			want := testReadObject(t, client, piv.ObjectCertDigitalSig)
			const firstSize = 256
			left := len(want) - firstSize
			if left <= 0 || left > 255 {
				t.Fatalf("fixture must need exactly one continuation, has %d bytes", len(want))
			}
			read := baselineReadCommand(piv.ObjectCertDigitalSig, firstSize)
			first := fusionImportExchange(t, conn, read, 0x6100|uint16(left), firstSize)
			if err := boundary(); err != nil {
				t.Fatal(err)
			}
			last := fusionImportExchange(t, conn, []byte{0, 0xc0, 0, 0, byte(left)}, iso7816.SwSuccess, left)
			if !bytes.Equal(first, want[:firstSize]) || !bytes.Equal(last, want[firstSize:]) {
				t.Fatal("response data changed across transaction boundary")
			}
			if tc.begin {
				if err := conn.End(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestFusionAPDUDiscardsPendingReadContinuation(t *testing.T) {
	device, _ := createCardFromSpec(t, store.NewMemory(), "abandoned-continuation", populatedFusionSpec(t))
	conn, client := selectedCard(t, device)
	const firstSize = 256
	left := len(testReadObject(t, client, piv.ObjectCertDigitalSig)) - firstSize
	if left <= 0 || left > 255 {
		t.Fatalf("fixture must need exactly one continuation, has %d remaining bytes", left)
	}
	read := baselineReadCommand(piv.ObjectCertDigitalSig, firstSize)
	fusionImportExchange(t, conn, read, 0x6100|uint16(left), firstSize)
	status := uint16(0x63c0) | uint16(device.Info().Counters["pin"].Left)
	fusionImportExchange(t, conn, []byte{0, 0x20, 0, 0x80}, status, 0)
	if reply, err := conn.Transmit([]byte{0, 0xc0, 0, 0, byte(left)}); reply != nil || !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatalf("GET RESPONSE after VERIFY returned %d bytes, error %v, want ErrUnmodeled", len(reply), err)
	}
	if err := device.Problems(); !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatalf("diagnostics = %v, want ErrUnmodeled", err)
	}
}

func TestFusionTransactionBoundaryDiscardsPreparedGeneration(t *testing.T) {
	fixture := newFusionECFixture(t, piv.AlgECCP384, elliptic.P384())
	for _, begin := range []bool{true, false} {
		name := "end"
		if begin {
			name = "begin"
		}
		t.Run(name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), fusionModel, "generation-boundary")
			conn, client := selectedCard(t, device)
			if !begin {
				if err := conn.Begin(); err != nil {
					t.Fatal(err)
				}
			}
			fusionImportAuthenticate(t, conn, kit.MGM())
			revision := device.Info().Revision
			writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:6])
			boundary := conn.End
			if begin {
				boundary = conn.Begin
			}
			if err := boundary(); err != nil {
				t.Fatal(err)
			}
			if key, err := client.GenerateKeyPair(fusionImportSlot, fixture.algorithm); key != nil || !iso7816.IsStatus(err, iso7816.SwWrongData) {
				t.Fatalf("GENERATE after boundary: key returned = %t, error = %v, want 6A80", key != nil, err)
			}
			if got := device.Info().Revision; got != revision {
				t.Fatalf("interrupted preparation published revision %d, want %d", got, revision)
			}
			if begin {
				if err := conn.End(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestFusionRejectBeforeDiscardsPreparedGeneration(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), fusionModel, "generation-reject-before")
	conn, client := selectedCard(t, device)
	fusionImportAuthenticate(t, conn, kit.MGM())
	revision := device.Info().Revision
	fixture := newFusionECFixture(t, piv.AlgECCP384, elliptic.P384())
	writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:6])
	if err := device.InjectFault(sim.Fault{Class: sim.CommandGetData, Point: sim.FaultRejectBefore, Occurrence: 1}); err != nil {
		t.Fatal(err)
	}
	read := baselineReadCommand(piv.ObjectCHUID, 256)
	if reply, err := conn.Transmit(read); reply != nil || !errors.Is(err, sim.ErrTransport) || !errors.Is(err, iso7816.ErrNotTransmitted) {
		t.Fatalf("faulted GET DATA returned %d bytes, error %v, want ErrTransport and ErrNotTransmitted", len(reply), err)
	}
	if key, err := client.GenerateKeyPair(fusionImportSlot, fixture.algorithm); key != nil || !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("GENERATE after rejected GET DATA: key returned = %t, error = %v, want 6A80", key != nil, err)
	}
	if got := device.Info().Revision; got != revision {
		t.Fatalf("interrupted preparation published revision %d, want %d", got, revision)
	}
}

func TestFusionChainAcknowledgmentDiscardsPreparedGeneration(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), fusionModel, "generation-chain")
	conn, client := selectedCard(t, device)
	fusionImportAuthenticate(t, conn, kit.MGM())
	revision := device.Info().Revision
	fixture := newFusionECFixture(t, piv.AlgECCP384, elliptic.P384())
	writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:6])

	value := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x42}, 320))
	first := fusionImportPutFrames(piv.ObjectCHUID, value, true)[0]
	fusionImportExchange(t, conn, first, iso7816.SwSuccess, 0)
	// The first frame alone interrupts the EC setup, before any PUT DATA write.
	if key, err := client.GenerateKeyPair(fusionImportSlot, fixture.algorithm); key != nil || !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("GENERATE after chained PUT DATA acknowledgment: key returned = %t, error = %v, want 6A80", key != nil, err)
	}
	if got := device.Info().Revision; got != revision {
		t.Fatalf("interrupted preparation published revision %d, want %d", got, revision)
	}
}
