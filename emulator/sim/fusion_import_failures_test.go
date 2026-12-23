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

func TestFusionImportRejectsInvalidSequences(t *testing.T) {
	fixture := newFusionECFixture(t, 0x11, elliptic.P256())
	other := newFusionECFixture(t, 0x11, elliptic.P256())
	for _, tc := range []struct {
		name     string
		prefix   []fusionImportComponent
		tag      uint
		rejected fusionImportComponent
		alg      byte
		status   uint16
	}{
		{"no management authorization", nil, fusionImportTag, fixture.components[0], 0x11, 0x6982},
		{"missing curve fields", fixture.components[:1], fusionImportTag, fixture.components[7], 0x11, 0x6a80},
		{"duplicate curve field", fixture.components[:2], fusionImportTag, fixture.components[1], 0x11, 0x6a80},
		{"mixed algorithm", fixture.components[:1], fusionImportTag, fixture.components[1], 0x14, 0x6a80},
		{"mixed slot", fixture.components[:1], 0xff900a, fixture.components[1], 0x11, 0x6a80},
		{"mismatched scalar", fixture.components[:7], fusionImportTag, other.components[7], 0x11, 0x6a80},
		{"non-key object", nil, 0xff9004, fixture.components[0], 0x11, 0x6a80},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-import-invalid")
			conn, _ := selectedCard(t, device)
			selectFusionAdmin(t, conn)
			if tc.status != 0x6982 {
				fusionImportAuthenticate(t, conn, kit.MGM())
			}
			before := device.Info().Revision
			writeFusionImportComponents(t, conn, fixture.algorithm, tc.prefix)
			fusionImportPut(t, conn, tc.tag, tc.rejected.encode(tc.alg), tc.status)
			if tc.status == 0x6982 {
				fusionImportAuthenticate(t, conn, kit.MGM())
			}
			next := fixture.components[max(1, len(tc.prefix))]
			fusionImportPut(t, conn, fusionImportTag, next.encode(fixture.algorithm), 0x6a80)
			fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)
			fusionImportMetadata(t, conn, 0xff900a, 0x03, 0xff, 0)
			fusionImportRead(t, conn, fusionImportMirrorTag, nil, 0)
			if device.Info().Revision != before {
				t.Fatal("invalid component sequence changed persistent state")
			}
			writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components)
			fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0xaa)
		})
	}
}

func TestFusionImportRejectsInconsistentRSACRT(t *testing.T) {
	fixture := newFusionRSAFixture(t, 0x07, 2048)
	device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-import-crt")
	conn, _ := selectedCard(t, device)
	selectFusionAdmin(t, conn)
	fusionImportAuthenticate(t, conn, kit.MGM())
	fixture.components[2].value[127] ^= 1
	last := len(fixture.components) - 1
	writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:last])
	fusionImportPut(t, conn, fusionImportTag, fixture.components[last].encode(fixture.algorithm), 0x6a80)
	fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)
}

func TestFusionImportInterruptionDiscardsStagedScalar(t *testing.T) {
	fixture := newFusionECFixture(t, 0x11, elliptic.P256())
	last := len(fixture.components) - 1
	scalar := fixture.components[last]
	for _, tc := range []struct {
		name        string
		beginBefore bool
		interrupt   func(*testing.T, *sim.Conn)
	}{
		{"begin transaction", false, func(t *testing.T, conn *sim.Conn) {
			if err := conn.Begin(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := conn.End(); err != nil {
					t.Error(err)
				}
			})
		}},
		{"end transaction", true, func(t *testing.T, conn *sim.Conn) {
			if err := conn.End(); err != nil {
				t.Fatal(err)
			}
		}},
		{"metadata read", false, func(t *testing.T, conn *sim.Conn) {
			fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)
		}},
		{"unrelated read", false, func(t *testing.T, conn *sim.Conn) {
			fusionImportExchange(t, conn, []byte{0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0}, 0x9000, 20)
		}},
		{"short scalar", false, func(t *testing.T, conn *sim.Conn) {
			short := scalar
			short.value = short.value[:len(short.value)-1]
			fusionImportPut(t, conn, fusionImportTag, short.encode(fixture.algorithm), 0x6a80)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-import-boundary")
			conn, _ := selectedCard(t, device)
			selectFusionAdmin(t, conn)
			fusionImportAuthenticate(t, conn, kit.MGM())
			if tc.beginBefore {
				if err := conn.Begin(); err != nil {
					t.Fatal(err)
				}
			}
			writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:last])
			tc.interrupt(t, conn)
			fusionImportPut(t, conn, fusionImportTag, scalar.encode(fixture.algorithm), 0x6a80)
			fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)
		})
	}
}

func TestFusionImportDisconnectDiscardsStagedComponents(t *testing.T) {
	fixture := newFusionRSAFixture(t, 0x07, 2048)
	device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-import-interrupt")
	conn, _ := selectedCard(t, device)
	fusionImportAuthenticate(t, conn, kit.MGM())
	before := device.Info().Revision
	modulusIndex := len(fixture.components) - 2
	writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:modulusIndex])
	modulus := fixture.components[modulusIndex].encode(fixture.algorithm)
	frames := fusionImportPutFrames(fusionImportTag, modulus, true)
	fusionImportExchange(t, conn, frames[0], 0x9000, 0)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}

	conn, _ = selectedCard(t, device)
	selectFusionAdmin(t, conn)
	fusionImportAuthenticate(t, conn, kit.MGM())
	fusionImportPut(t, conn, fusionImportTag, modulus, 0x6a80, 216, 57)
	fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)
	if device.Info().Revision != before {
		t.Fatal("disconnect published a partial key")
	}
	writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components)
	fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0xaa)
}

func TestFusionP256PublicObjectClearDiscardsGenerationAndImportPreparation(t *testing.T) {
	fixture := newFusionECFixture(t, 0x11, elliptic.P256())
	for _, view := range []struct {
		name string
		tag  uint
	}{{"standard", piv.ObjectCertKeyMgmt}, {"mirror", fusionImportMirrorTag}} {
		t.Run(view.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-p256-clear")
			conn, client := selectedCard(t, device)
			selectFusionAdmin(t, conn)
			fusionImportAuthenticate(t, conn, kit.MGM())
			prepareAndClear := func() {
				t.Helper()
				writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:6])
				fusionImportPut(t, conn, view.tag, []byte{0x53, 0}, 0x9000)
			}
			prepareAndClear()
			fusionImportPut(t, conn, fusionImportTag, fixture.components[6].encode(fixture.algorithm), 0x6a80)
			prepareAndClear()
			fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)
			if _, err := client.GenerateKeyPair(fusionImportSlot, fixture.algorithm); !iso7816.IsStatus(err, 0x6985) {
				t.Fatalf("P-256 generation with parameters loaded before the public-object clear: %v", err)
			}
		})
	}
}

func TestFusionImportSnapshotAfterInterruptedCommit(t *testing.T) {
	fixture := newFusionECFixture(t, 0x11, elliptic.P256())
	for _, tc := range []struct {
		name    string
		point   sim.FaultPoint
		applied bool
	}{
		{"before commit", sim.FaultAbortBeforeCommit, false},
		{"after commit", sim.FaultDropAfterCommit, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "fusion-import-fault"
			repo := store.NewMemory()
			device, kit := createTestCard(t, repo, "fusion-public@1", id)
			conn, _ := selectedCard(t, device)
			fusionImportAuthenticate(t, conn, kit.MGM())
			before := device.Info().Revision
			last := len(fixture.components) - 1
			writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:last])
			fault := sim.Fault{Class: sim.CommandPutDataFinal, Point: tc.point, Occurrence: 1}
			if err := device.InjectFault(fault); err != nil {
				t.Fatal(err)
			}
			payload := fixture.components[last].encode(fixture.algorithm)
			frame := fusionImportPutFrames(fusionImportTag, payload, true)[0]
			if _, err := conn.Transmit(frame); !errors.Is(err, sim.ErrTransport) {
				t.Fatalf("faulted import: %v", err)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			conn, client := selectedCard(t, device)
			selectFusionAdmin(t, conn)
			fusionImportRead(t, conn, fusionImportMirrorTag, nil, 0)
			if tc.applied {
				fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0xaa)
				checkFusionImportedKey(t, client, kit, fusionImportSlot, fixture)
				before++
			} else {
				checkFusionImportDeleted(t, conn, client, fusionKeyManagementImportTarget, fixture)
			}
			if device.Info().Revision != before {
				t.Fatal("snapshot has an unexpected committed revision")
			}
		})
	}
}

func TestFusionImportClearsAreIndependent(t *testing.T) {
	fixture := newFusionECFixture(t, 0x11, elliptic.P256())
	for _, publicFirst := range []bool{false, true} {
		name := "private first"
		if publicFirst {
			name = "public first"
		}
		t.Run(name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-import-clear")
			conn, client := selectedCard(t, device)
			selectFusionAdmin(t, conn)
			fusionImportAuthenticate(t, conn, kit.MGM())
			writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components)
			fusionImportPut(t, conn, fusionImportMirrorTag, fixture.vendorMirror, 0x9000)
			fusionImportRead(t, conn, piv.ObjectCertKeyMgmt, fixture.vendorMirror, 0)
			fusionImportPut(t, conn, fusionImportMirrorTag, []byte{0x53, 0}, 0x9000)
			fusionImportRead(t, conn, fusionImportMirrorTag, nil, 0)
			fusionImportRead(t, conn, piv.ObjectCertKeyMgmt, nil, 0)
			fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0xaa)
			checkFusionImportedKey(t, client, kit, fusionImportSlot, fixture)
			fusionImportPut(t, conn, fusionImportMirrorTag, fixture.vendorMirror, 0x9000)

			private := []byte{0x7f, 0x48, 0}
			public := []byte{0x7f, 0x49, 0}
			if publicFirst {
				fusionImportPut(t, conn, fusionImportTag, public, 0x9000)
				fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0)
				if err := checkFusionSignature(client, fixture.algorithm, fusionImportSlot, fixture.public); err != nil {
					t.Fatalf("private key after public clear: %v", err)
				}
				fusionImportPut(t, conn, fusionImportTag, private, 0x9000)
			} else {
				fusionImportPut(t, conn, fusionImportTag, private, 0x9000)
				fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0xaa)
				if err := checkFusionSignature(client, fixture.algorithm, fusionImportSlot, fixture.public); !iso7816.IsStatus(err, 0x6a86) {
					t.Fatalf("operation after private clear: %v", err)
				}
				fusionImportPut(t, conn, fusionImportTag, public, 0x9000)
			}
			fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)
			fusionImportRead(t, conn, fusionImportMirrorTag, fixture.vendorMirror, 0)
			fusionImportPut(t, conn, fusionImportMirrorTag, []byte{0x53, 0}, 0x9000)
			fusionImportRead(t, conn, fusionImportMirrorTag, nil, 0)
			fusionImportRead(t, conn, piv.ObjectCertKeyMgmt, nil, 0)
		})
	}
}

func TestFusionImportPreservesGeneratedSlotAndLegacySnapshot(t *testing.T) {
	const id = "fusion-import-existing"
	fixture := newFusionRSAFixture(t, 0x07, 2048)
	repo := store.NewMemory()
	device, kit := createTestCard(t, repo, "fusion-public@1", id)
	conn, client := selectedCard(t, device)
	selectFusionAdmin(t, conn)
	fusionImportAuthenticate(t, conn, kit.MGM())
	generated, err := client.GenerateKeyPair(fusionImportSlot, fixture.algorithm)
	if err != nil {
		t.Fatal(err)
	}
	fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0x55)
	before := device.Info().Revision
	last := len(fixture.components) - 1
	writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:last])
	fusionImportPut(t, conn, fusionImportTag, fixture.components[last].encode(fixture.algorithm), 0x6985)
	fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0x55)
	if device.Info().Revision != before {
		t.Fatal("refused replacement changed persistent state")
	}

	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	lease, err := repo.Open(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	_, snapshot, loadErr := lease.Load()
	closeErr := lease.Close()
	if err := errors.Join(loadErr, closeErr); err != nil {
		t.Fatal(err)
	}
	// Pre-import snapshots had no origin property for generated keys.
	if bytes.Contains(snapshot, []byte(`"Imported"`)) {
		t.Fatal("generated key snapshot no longer uses the legacy encoding")
	}
	device = reopenTestCard(t, repo, id)
	conn, client = selectedCard(t, device)
	selectFusionAdmin(t, conn)
	fusionImportMetadata(t, conn, fusionImportTag, 0x05, fixture.algorithm, 0x55)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	if err := checkFusionSignature(client, fixture.algorithm, fusionImportSlot, generated); err != nil {
		t.Fatalf("restored generated key: %v", err)
	}
}

func writeFusionImportComponents(t *testing.T, conn *sim.Conn, algorithm byte, components []fusionImportComponent) {
	t.Helper()
	for _, component := range components {
		fusionImportPut(t, conn, fusionImportTag, component.encode(algorithm), 0x9000)
	}
}
