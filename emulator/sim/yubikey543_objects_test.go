package sim_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/state"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/vendors"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var yubiKey543WritableObjects = []struct {
	tag         uint
	pinRequired bool
}{
	{0x5fc100, false}, {0x5fc103, true}, {0x5fc104, false}, {0x5fc106, false},
	{0x5fc107, false}, {0x5fc108, true}, {0x5fc109, true},
	{0x5fc10c, false}, {0x5fc121, true}, {0x5fc122, false},
	{0x5fc123, false}, {0x5fc12f, false}, {0x5fff00, false},
	{0x5fff02, false}, {0x5fff03, false}, {0x5fff10, false}, {0x5fff11, false},
}

func TestYubiKey543ObjectWrites(t *testing.T) {
	repo := store.NewMemory()
	const id = "object-writes"
	chuid := []byte{0x53, 3, 4, 5, 6}
	dev, kit := createTestCardFromSpec(t, repo, id, sim.Spec{
		Model: yubiKey543Model, Objects: map[uint][]byte{piv.ObjectCHUID: chuid},
	})
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	assertYubiKey543PriorCellLayout(t, repo, id)
	dev = reopenTestCard(t, repo, id)
	client, _, conn := selectTestCard(t, dev)
	values := make(map[uint][]byte, len(yubiKey543WritableObjects))
	revision := dev.Info().Revision
	for _, object := range yubiKey543WritableObjects {
		values[object.tag] = []byte{0x53, 3, 1, 2, byte(object.tag)}
		assertYubiKey543Write(t, client, object.tag, values[object.tag], iso7816.SwSecurityNotSatisfied)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	for _, object := range yubiKey543WritableObjects {
		assertYubiKey543Write(t, client, object.tag, values[object.tag], iso7816.SwSecurityNotSatisfied)
		assertYubiKey543Read(t, client, object.tag, nil, iso7816.SwFileNotFound)
	}
	if dev.Info().Revision != revision {
		t.Fatal("refused writes changed persisted state")
	}
	if err := dev.Reinsert(); err != nil {
		t.Fatal(err)
	}
	client, _, conn = selectTestCard(t, dev)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	for _, object := range yubiKey543WritableObjects {
		assertYubiKey543Write(t, client, object.tag, values[object.tag], iso7816.SwSuccess)
		if object.pinRequired {
			assertYubiKey543Read(t, client, object.tag, nil, iso7816.SwSecurityNotSatisfied)
		} else {
			assertYubiKey543Read(t, client, object.tag, values[object.tag], iso7816.SwSuccess)
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}

	dev = reopenTestCard(t, repo, id)
	client, _, conn = selectTestCard(t, dev)
	clear := []byte{0x53, 0}
	revision = dev.Info().Revision
	for _, object := range yubiKey543WritableObjects {
		assertYubiKey543Write(t, client, object.tag, clear, iso7816.SwSecurityNotSatisfied)
		if object.pinRequired {
			assertYubiKey543Read(t, client, object.tag, nil, iso7816.SwSecurityNotSatisfied)
		} else {
			assertYubiKey543Read(t, client, object.tag, values[object.tag], iso7816.SwSuccess)
		}
	}
	if dev.Info().Revision != revision {
		t.Fatal("refused clears changed persisted state")
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	for _, object := range yubiKey543WritableObjects {
		assertYubiKey543Read(t, client, object.tag, values[object.tag], iso7816.SwSuccess)
	}
	assertYubiKey543Read(t, client, piv.ObjectCHUID, chuid, iso7816.SwSuccess)
	if err := dev.Reinsert(); err != nil {
		t.Fatal(err)
	}
	client, _, conn = selectTestCard(t, dev)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	for _, object := range yubiKey543WritableObjects {
		assertYubiKey543Write(t, client, object.tag, clear, iso7816.SwSuccess)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	assertYubiKey543PriorCellLayout(t, repo, id)
	dev = reopenTestCard(t, repo, id)
	client, _, _ = selectTestCard(t, dev)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	for _, object := range yubiKey543WritableObjects {
		assertYubiKey543Read(t, client, object.tag, nil, iso7816.SwFileNotFound)
	}
}

func TestYubiKey543RefusedObjectWrites(t *testing.T) {
	chuid := []byte{0x53, 3, 1, 2, 3}
	dev, kit := createTestCardFromSpec(t, store.NewMemory(), "refused-object-writes", sim.Spec{
		Model: yubiKey543Model, Objects: map[uint][]byte{piv.ObjectCHUID: chuid},
	})
	client, _, _ := selectTestCard(t, dev)
	revision := dev.Info().Revision
	twoByteSelectors := []uint{0x0100, 0x0101, 0x0102, 0x0500, 0x3001, 0x6010, 0x6011, 0x6030, 0x9000}
	assertRefused := func(want uint16) {
		t.Helper()
		for _, tag := range append(slices.Clone(twoByteSelectors), 0x7e, 0x7f61) {
			assertYubiKey543Write(t, client, tag, chuid, want)
			assertYubiKey543Read(t, client, piv.ObjectCHUID, chuid, iso7816.SwSuccess)
			version := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
			if !bytes.Equal(version, []byte{5, 4, 3}) {
				t.Fatalf("GET VERSION after PUT DATA %X = %X, want 050403", tag, version)
			}
		}
		for _, tag := range twoByteSelectors {
			assertYubiKey543Read(t, client, tag, nil, iso7816.SwFileNotFound)
		}
	}
	assertRefused(iso7816.SwSecurityNotSatisfied)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	assertRefused(iso7816.SwSecurityNotSatisfied)
	if err := dev.Reinsert(); err != nil {
		t.Fatal(err)
	}
	client, _, _ = selectTestCard(t, dev)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	assertRefused(iso7816.SwWrongData)
	if dev.Info().Revision != revision {
		t.Fatal("object probes changed persisted state")
	}
}

func TestYubiKey543SeedObjects(t *testing.T) {
	var spec sim.Spec
	if err := json.Unmarshal([]byte(`{
		"model": "yubikey-5c-nfc-5.4.3",
		"objects": {
			"5fc100": "5303010200", "5fc103": "5303010203", "5fc104": "5303010204", "5fc106": "5303010206",
			"5fc107": "5303010207", "5fc108": "5303010208", "5fc109": "5303010209",
			"5fc10c": "530301020c", "5fc121": "5303010221", "5fc122": "5303010222", "5fc123": "5303010223",
			"5fc12f": "530301022f", "5fff00": "5303010200", "5fff02": "5303010202", "5fff03": "5303010203",
			"5fff10": "5303010210", "5fff11": "5303010211"
		}
	}`), &spec); err != nil {
		t.Fatal(err)
	}
	repo := store.NewMemory()
	const id = "seed-objects"
	dev, kit := createTestCardFromSpec(t, repo, id, spec)
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	dev = reopenTestCard(t, repo, id)
	client, _, conn := selectTestCard(t, dev)
	for _, object := range yubiKey543WritableObjects {
		if object.pinRequired {
			assertYubiKey543Read(t, client, object.tag, nil, iso7816.SwSecurityNotSatisfied)
		} else {
			assertYubiKey543Read(t, client, object.tag, spec.Objects[object.tag], iso7816.SwSuccess)
		}
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	for _, object := range yubiKey543WritableObjects {
		assertYubiKey543Read(t, client, object.tag, spec.Objects[object.tag], iso7816.SwSuccess)
		assertYubiKey543Write(t, client, object.tag, []byte{0x53, 0}, iso7816.SwSuccess)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dev.RestoreInitial(); err != nil {
		t.Fatal(err)
	}
	client, _, _ = selectTestCard(t, dev)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	for _, object := range yubiKey543WritableObjects {
		assertYubiKey543Read(t, client, object.tag, spec.Objects[object.tag], iso7816.SwSuccess)
	}
}

func TestYubiKey5ObjectSeedScope(t *testing.T) {
	for _, tc := range []struct {
		model string
		tags  []uint
	}{
		{yubiKey543Model, []uint{0x0101, 0x3001, 0x7e, 0x7f61, 0x5fff01}},
		{yubiKey573Model, []uint{0x5fc103, 0x5fc10c, 0x5fff00, 0x5fff02}},
		{yubiKey574Model, []uint{0x5fc103, 0x5fc10c, 0x5fff00, 0x5fff02}},
	} {
		for _, tag := range tc.tags {
			spec := sim.Spec{Model: tc.model, Objects: map[uint][]byte{tag: {0x53, 3, 1, 2, 3}}}
			dev, err := sim.Create(t.Context(), store.NewMemory(), "unsupported-seed", spec, nil)
			if dev != nil {
				_ = dev.Close()
			}
			if dev != nil || err == nil || !strings.Contains(err.Error(), fmt.Sprintf("does not support seeding object %X", tag)) {
				t.Fatalf("%s seed %X returned device %v and error %v, want unsupported object error", tc.model, tag, dev, err)
			}
		}
	}
}

func assertYubiKey543PriorCellLayout(t *testing.T, repo store.Repository, id string) {
	t.Helper()
	lease, err := repo.Open(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	_, data, err := lease.Load()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _, _, err := state.Decode(data, vendors.Lookup)
	if err != nil {
		t.Fatal(err)
	}
	// The earlier v3 layout had CHUID and a certificate and public key cell
	// for each user slot. New empty objects require no additional cells.
	const cells = 1 + 2*24
	if len(snapshot.Initial.Cells) != cells || len(snapshot.Current.Cells) != cells {
		t.Fatalf("initial/current cells = %d/%d, want %d/%d", len(snapshot.Initial.Cells), len(snapshot.Current.Cells), cells, cells)
	}
}

func assertYubiKey543Read(t *testing.T, client *piv.Client, tag uint, want []byte, status uint16) {
	t.Helper()
	got, err := client.GetData(tag)
	if status == iso7816.SwSuccess {
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("GET DATA %X = %X (%v), want %X", tag, got, err, want)
		}
	} else if got != nil || !iso7816.IsStatus(err, status) {
		t.Fatalf("GET DATA %X = %X (%v), want %04X", tag, got, err, status)
	}
}

func assertYubiKey543Write(t *testing.T, client *piv.Client, tag uint, value []byte, status uint16) {
	t.Helper()
	err := client.PutData(tag, value)
	if status == iso7816.SwSuccess && err != nil || status != iso7816.SwSuccess && !iso7816.IsStatus(err, status) {
		t.Fatalf("PUT DATA %X = %v, want %04X", tag, err, status)
	}
}
