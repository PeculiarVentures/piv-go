package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type fusionImportTarget struct {
	slot       piv.Slot
	generation uint
	mirror     uint
}

var fusionKeyManagementImportTarget = fusionImportTarget{fusionImportSlot, fusionImportTag, fusionImportMirrorTag}

var fusionPrimaryImportTargets = [...]fusionImportTarget{
	{piv.SlotAuthentication, 0xff900a, 0xfff305},
	{piv.SlotSignature, 0xff900c, 0xfff30a},
	fusionKeyManagementImportTarget,
	{piv.SlotCardAuth, 0xff900e, 0xfff301},
}

func fusionRetiredImportTargets() []fusionImportTarget {
	targets := []fusionImportTarget{{0x82, 0xff9010, 0xfff30e}, {0x83, 0xff9011, 0xfff327}}
	for slot := piv.Slot(0x84); slot <= 0x95; slot++ {
		targets = append(targets, fusionImportTarget{slot, 0xff9012 + uint(slot-0x84), 0xfff310 + uint(slot-0x84)})
	}
	return targets
}

func TestFusionImportAllSlots(t *testing.T) {
	targets := append(fusionPrimaryImportTargets[:], fusionRetiredImportTargets()...)
	t.Run("P-256", func(t *testing.T) {
		testFusionImportTargets(t, targets, func(t *testing.T) fusionImportFixture {
			return newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
		})
	})
	boundaryTargets := []fusionImportTarget{targets[0], targets[3], targets[4], targets[len(targets)-1]}
	for _, tc := range []struct {
		name      string
		algorithm byte
		bits      int
	}{
		{"P-384", piv.AlgECCP384, 0},
		{"RSA-2048", piv.AlgRSA2048, 2048},
		{"RSA-3072", piv.AlgRSA3072, 3072},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fixture fusionImportFixture
			if tc.bits == 0 {
				fixture = newFusionECFixture(t, tc.algorithm, elliptic.P384())
			} else {
				fixture = newFusionRSAFixture(t, tc.algorithm, tc.bits)
			}
			testFusionImportTargets(t, boundaryTargets, func(*testing.T) fusionImportFixture { return fixture })
		})
	}
}

func testFusionImportTargets(t *testing.T, targets []fusionImportTarget, newFixture func(*testing.T) fusionImportFixture) {
	t.Helper()
	const (
		id              = "fusion-import-targets"
		unrelatedMirror = 0xfff30d
	)
	repo := store.NewMemory()
	dev, kit := createTestCard(t, repo, "fusion-public@1", id)
	client, _, conn := selectTestCard(t, dev)
	selectFusionAdmin(t, conn)
	fusionImportAuthenticate(t, conn, kit.MGM())
	putFusionObject(t, client, unrelatedMirror, []byte{0x53, 0x02, 0xfe, 0x00})

	fixtures := make([]fusionImportFixture, len(targets))
	standards := make([]uint, len(targets))
	for i, target := range targets {
		t.Logf("importing slot %s at %06X", target.slot, target.generation)
		fixture := newFixture(t)
		standard, err := piv.ObjectIDForSlot(target.slot)
		if err != nil {
			t.Fatal(err)
		}
		fixtures[i], standards[i] = fixture, standard
		if ref := fusionImportMetadata(t, conn, target.generation, 0x03, 0xff, 0x00); ref != byte(target.slot) {
			t.Fatalf("generation object %06X has key reference %02X, want %s", target.generation, ref, target.slot)
		}
		for _, component := range fixture.components {
			fusionImportPut(t, conn, target.generation, component.encode(fixture.algorithm), 0x9000)
		}
		fusionImportMetadata(t, conn, target.generation, 0x05, fixture.algorithm, 0xaa)
		assertFusionObjectPair(t, client, standard, target.mirror, false)
		putFusionObject(t, client, target.mirror, fixture.canonicalMirror)
		assertFusionObjectPair(t, client, standard, target.mirror, true)
		assertFusionImportMirrorReference(t, conn, target.mirror, standard)
	}
	if data := testReadObject(t, client, unrelatedMirror); !bytes.Equal(data, []byte{0x53, 0x02, 0xfe, 0x00}) {
		t.Fatal("slot import changed the unrelated mirror")
	}
	emptyObject := iso7816.EncodeTLV(0x53, nil)
	putFusionObject(t, client, unrelatedMirror, emptyObject)
	assertFusionPublicStatus(t, client, unrelatedMirror, 0x6a80)

	saved := readSavedFusion(t, dev, repo, id)
	if len(saved.Initial.FusionGeneration) != 0 || len(saved.Current.FusionGeneration) != len(targets) {
		t.Fatal("snapshot does not contain exactly the imported generation objects")
	}
	dev = reopenTestCard(t, repo, id)
	client, _, conn = selectTestCard(t, dev)
	selectFusionAdmin(t, conn)
	if err := checkFusionSignature(client, fixtures[0].algorithm, targets[0].slot, fixtures[0].public); !iso7816.IsStatus(err, 0x6982) {
		t.Fatalf("signing with an imported key before PIN verification: %v", err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	fusionImportAuthenticate(t, conn, kit.MGM())

	for i, target := range targets {
		t.Logf("verifying and clearing slot %s at %06X after reopen", target.slot, target.generation)
		fixture, standard := fixtures[i], standards[i]
		object := saved.Current.FusionGeneration[target.generation]
		if !object.Imported || !object.PrivatePresent || !object.PublicPresent || object.Algorithm != fixture.algorithm {
			t.Fatalf("stored generation state for slot %s does not identify the imported key", target.slot)
		}
		fusionImportMetadata(t, conn, target.generation, 0x05, fixture.algorithm, 0xaa)
		assertFusionObjectPair(t, client, standard, target.mirror, true)
		if key, err := client.ReadPublicKey(target.slot); err != nil || !piv.PublicKeysEqual(key, fixture.public) {
			t.Fatalf("read of the persisted public key in slot %s: %v", target.slot, err)
		}
		if err := checkFusionSignature(client, fixture.algorithm, target.slot, fixture.public); err != nil {
			t.Fatalf("signing with the persisted key in slot %s: %v", target.slot, err)
		}

		fusionImportPut(t, conn, target.generation, iso7816.EncodeTLV(0x7f48, nil), 0x9000)
		if err := checkFusionSignature(client, fixture.algorithm, target.slot, fixture.public); !iso7816.IsStatus(err, 0x6a86) {
			t.Fatalf("signing after clearing the private generation object for slot %s: %v", target.slot, err)
		}
		fusionImportMetadata(t, conn, target.generation, 0x05, fixture.algorithm, 0xaa)
		fusionImportPut(t, conn, target.generation, iso7816.EncodeTLV(0x7f49, nil), 0x9000)
		fusionImportMetadata(t, conn, target.generation, 0x03, 0xff, 0x00)
		assertFusionObjectPair(t, client, standard, target.mirror, true)
		putFusionObject(t, client, standard, emptyObject)
		assertFusionObjectPair(t, client, standard, target.mirror, false)
	}
	if saved := readSavedFusion(t, dev, repo, id); len(saved.Current.FusionGeneration) != 0 {
		t.Fatal("cleared generation objects survived in the snapshot")
	}
}

func putFusionObject(t *testing.T, client *piv.Client, tag uint, data []byte) {
	t.Helper()
	if err := client.PutData(tag, data); err != nil {
		t.Fatalf("write public object %06X: %v", tag, err)
	}
}

func assertFusionImportMirrorReference(t *testing.T, conn *sim.Conn, mirror, standard uint) {
	t.Helper()
	cmd := iso7816.Command{Cla: 0x81, Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x4d, iso7816.EncodeTag(mirror)), Le: 256}
	data := assertFusionAPDU(t, conn, cmd.Bytes(), 0x9000)
	fields := assertFusionTLVTags(t, data, []uint{0xe2})
	descriptor := assertFusionTLVTags(t, fields[0].Value, []uint{0xa0, 0x83, 0x84, 0x8a, 0x80, 0x81})
	if !bytes.Equal(descriptor[2].Value, iso7816.EncodeTag(standard)) || !bytes.Equal(descriptor[3].Value, []byte{0x05}) {
		t.Fatalf("mirror %06X did not report a present object at %06X", mirror, standard)
	}
}
