package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionVendorImportLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name         string
		algorithm    byte
		curve        elliptic.Curve
		rsaBits      int
		componentLC  [][]byte
		mirrorLC     []byte
		mirrorLength int
		continuation byte
	}{
		{"P-256", 0x11, elliptic.P256(), 0, [][]byte{{45}, {45}, {45}, {78}, {45}, {15}, {78}, {45}}, []byte{82}, 77, 0},
		{"P-384", 0x14, elliptic.P384(), 0, [][]byte{{61}, {61}, {61}, {110}, {61}, {15}, {110}, {61}}, []byte{114}, 109, 0},
		{"RSA-2048", 0x07, nil, 2048, [][]byte{{143}, {143}, {143}, {143}, {143}, {216, 57}, {16}}, []byte{216, 68}, 279, 0x17},
		{"RSA-3072", 0x05, nil, 3072, [][]byte{{207}, {207}, {207}, {207}, {207}, {216, 185}, {16}}, []byte{216, 196}, 407, 0x97},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var fixture fusionImportFixture
			if tc.rsaBits == 0 {
				fixture = newFusionECFixture(t, tc.algorithm, tc.curve)
			} else {
				fixture = newFusionRSAFixture(t, tc.algorithm, tc.rsaBits)
			}
			if len(fixture.vendorMirror) != tc.mirrorLength {
				t.Fatalf("fixture mirror length %d, want %d", len(fixture.vendorMirror), tc.mirrorLength)
			}

			const id = "fusion-vendor-import"
			repo := store.NewMemory()
			device, kit := createTestCardFromSpec(t, repo, id, populatedFusionImage(t))
			conn, client := selectedCard(t, device)
			selectFusionAdmin(t, conn)
			fusionImportSelectVendor(t, conn)
			neighbor := testReadObject(t, client, piv.ObjectCertDigitalSig)
			fusionImportAuthenticate(t, conn, kit.MGM())
			fusionImportAuthenticate(t, conn, kit.MGM())
			fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)

			before := device.Info().Revision
			for i, component := range fixture.components {
				fusionImportPut(t, conn, fusionImportTag, component.encode(tc.algorithm), 0x9000, tc.componentLC[i]...)
				wantRevision := before
				if i == len(fixture.components)-1 {
					wantRevision++
				}
				if got := device.Info().Revision; got != wantRevision {
					t.Fatalf("component %02X left revision %d, want %d", component.tag, got, wantRevision)
				}
			}
			fusionImportPut(t, conn, fusionImportMirrorTag, fixture.vendorMirror, 0x9000, tc.mirrorLC...)
			fusionImportMetadata(t, conn, fusionImportTag, 0x05, tc.algorithm, 0xaa)
			fusionImportRead(t, conn, fusionImportMirrorTag, fixture.vendorMirror, tc.continuation)
			fusionImportMalformedAuth(t, conn)
			fusionImportMetadata(t, conn, fusionImportTag, 0x05, tc.algorithm, 0xaa)
			fusionImportRead(t, conn, fusionImportMirrorTag, fixture.vendorMirror, tc.continuation)
			checkFusionImportedKey(t, client, kit, fusionImportSlot, fixture)

			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			conn, _ = selectedCard(t, device)
			selectFusionAdmin(t, conn)
			fusionImportMetadata(t, conn, fusionImportTag, 0x05, tc.algorithm, 0xaa)
			fusionImportRead(t, conn, fusionImportMirrorTag, fixture.vendorMirror, tc.continuation)

			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			conn, client = selectedCard(t, device)
			selectFusionAdmin(t, conn)
			fusionImportMetadata(t, conn, fusionImportTag, 0x05, tc.algorithm, 0xaa)
			fusionImportRead(t, conn, fusionImportMirrorTag, fixture.vendorMirror, tc.continuation)
			checkFusionImportedKey(t, client, kit, fusionImportSlot, fixture)

			fusionImportAuthenticate(t, conn, kit.MGM())
			fusionImportPut(t, conn, fusionImportTag, []byte{0x7f, 0x48, 0}, 0x9000, 8)
			fusionImportPut(t, conn, fusionImportTag, []byte{0x7f, 0x49, 0}, 0x9000, 8)
			fusionImportPut(t, conn, fusionImportMirrorTag, []byte{0x53, 0}, 0x9000, 7)
			fusionImportMalformedAuth(t, conn)
			checkFusionImportDeleted(t, conn, client, fusionKeyManagementImportTarget, fixture)
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			conn, client = selectedCard(t, device)
			selectFusionAdmin(t, conn)
			checkFusionImportDeleted(t, conn, client, fusionKeyManagementImportTarget, fixture)
			if got := testReadObject(t, client, piv.ObjectCertDigitalSig); !bytes.Equal(got, neighbor) {
				t.Fatal("slot 9C object changed during import or deletion of slot 9D")
			}
		})
	}
}

func checkFusionImportedKey(t *testing.T, client *piv.Client, kit *sim.Credentials, slot piv.Slot, fixture fusionImportFixture) {
	t.Helper()
	// Private operations and their PIN policy are simulator assumptions.
	if err := checkFusionSignature(client, fixture.algorithm, slot, fixture.public); !iso7816.IsStatus(err, 0x6982) {
		t.Fatalf("imported key operation without PIN: %v", err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	if err := checkFusionSignature(client, fixture.algorithm, slot, fixture.public); err != nil {
		t.Fatalf("host verification of imported key operation: %v", err)
	}
}

func checkFusionImportDeleted(t *testing.T, conn *sim.Conn, client *piv.Client, target fusionImportTarget, fixture fusionImportFixture) {
	t.Helper()
	if ref := fusionImportMetadata(t, conn, target.generation, 0x03, 0xff, 0); ref != byte(target.slot) {
		t.Fatalf("empty generation object %06X identifies slot %02X, want %s", target.generation, ref, target.slot)
	}
	fusionImportRead(t, conn, target.mirror, nil, 0)
	if err := checkFusionSignature(client, fixture.algorithm, target.slot, fixture.public); !iso7816.IsStatus(err, 0x6a86) {
		t.Fatalf("operation after deletion: %v", err)
	}
}

func TestFusionVendorImportRejectsRSA4096Component(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-rsa4096")
	conn, _ := selectedCard(t, device)
	selectFusionAdmin(t, conn)
	fusionImportSelectVendor(t, conn)
	fusionImportAuthenticate(t, conn, kit.MGM())
	fusionImportAuthenticate(t, conn, kit.MGM())
	fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)
	component := fusionImportComponent{0x7f48, 0x92, bytes.Repeat([]byte{0xb1}, 256)}
	before := device.Info().Revision
	fusionImportPut(t, conn, fusionImportTag, component.encode(0x30), 0x6a80, 216, 57)
	fusionImportMetadata(t, conn, fusionImportTag, 0x03, 0xff, 0)
	fusionImportRead(t, conn, fusionImportMirrorTag, nil, 0)
	if device.Info().Revision != before {
		t.Fatal("refused RSA-4096 component changed persistent state")
	}
}

func fusionManagedImportSession(device *sim.Device, card piv.Card, kit *sim.Credentials) (*adapters.Session, *adapters.TraceCollector) {
	trace := adapters.NewTraceCollector(adapters.TraceModeCombined)
	session := adapters.NewSession(piv.NewClient(piv.WithAPDULogger(card, trace)),
		adapters.WithReaderName(device.Info().ReaderName),
		adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM()),
		adapters.WithTraceCollector(trace),
	)
	return session, trace
}

func fusionManagedImportFrames(target fusionImportTarget, fixture fusionImportFixture) [][]byte {
	var frames [][]byte
	for _, component := range fixture.components {
		frames = append(frames, fusionImportPutFrames(target.generation, component.encode(fixture.algorithm), false)...)
	}
	return append(frames, fusionImportPutFrames(target.mirror, fixture.canonicalMirror, false)...)
}

func fusionRawAPDULogCount(trace *adapters.TraceCollector) int {
	return len(trace.APDULog()) - len(trace.EventLog())
}

type fusionImportRecorder struct {
	*sim.Conn
	writes [][]byte
}

func (c *fusionImportRecorder) Transmit(frame []byte) ([]byte, error) {
	if len(frame) >= 2 && frame[1] == 0xdb {
		c.writes = append(c.writes, bytes.Clone(frame))
	}
	return c.Conn.Transmit(frame)
}

func (c *fusionImportRecorder) DirectAPDUResponses(transport any) bool {
	return c == transport
}

func (c *fusionImportRecorder) checkWrites(t *testing.T, want [][]byte) {
	t.Helper()
	if len(c.writes) != len(want) {
		t.Fatalf("SDK sent %d PUT DATA frames, want %d", len(c.writes), len(want))
	}
	for i, frame := range want {
		if !bytes.Equal(c.writes[i], frame) {
			t.Fatalf("SDK PUT DATA frame %d did not match the expected encoding", i+1)
		}
	}
	c.writes = nil
}
