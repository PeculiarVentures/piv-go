package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"reflect"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/simtest"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionAdapterFallbacks(t *testing.T) {
	const slot = piv.SlotSignature
	spec := sim.Spec{Model: fusionModel}
	dev := simtest.New(t, spec)
	kit, err := sim.FactoryCredentials(spec.Model)
	if err != nil {
		t.Fatal(err)
	}
	client, rt, conn := selectTestCard(t, dev)
	if status := testPINRemaining(t, rt); status != 5 {
		t.Fatalf("SafeNet PIN retry count = %d, want 5", status)
	}
	var adminSelect bool
	for _, event := range dev.Events() {
		if event.SW == 0x6881 {
			adminSelect = true
		}
	}
	if !adminSelect {
		t.Fatal("first metadata read did not require admin selection")
	}

	fixture := newFusionECFixture(t, piv.AlgECCP256, elliptic.P256())
	importFusionAdapterFixture(t, conn, kit, fusionPrimaryImportTargets[1], fixture)
	desc, err := slots.DescribeSlot(rt, piv.SlotSignature)
	if err != nil || desc.PublicKey == nil || desc.PublicKeyError != nil ||
		desc.PublicKeySource != adapters.PublicKeySourceStoredTemplate ||
		desc.CertState != adapters.SlotStateAbsent || desc.KeyState != adapters.SlotStateUnknown {
		t.Fatalf("stored public template slot state = %+v, %v", desc, err)
	}
	cert := issueSimulatorCertificate(t, desc.PublicKey)
	session := adapters.NewSession(client, adapters.WithReaderName(dev.Info().ReaderName),
		adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM()))
	if err := safenet.NewAdapter().PutCertificate(session, slot, cert); err != nil {
		t.Fatal(err)
	}
	observed, err := client.ReadCertificate(slot)
	if err != nil || !bytes.Equal(observed, cert) {
		t.Fatalf("certificate was not installed: %v", err)
	}
	if after, err := slots.DescribeSlot(rt, slot); err != nil || !piv.PublicKeysEqual(after.PublicKey, desc.PublicKey) {
		t.Fatalf("certificate installation changed the slot's public key: %v", err)
	}
}

func TestPublicSpecAbsentVersusEmpty(t *testing.T) {
	spec := sim.Spec{Model: fusionModel, Serial: 12345678, Objects: map[uint][]byte{piv.ObjectCHUID: {0x53, 0x00}}}
	repo := store.NewMemory()
	dev, kit := createTestCardFromSpec(t, repo, "edited-card", spec)
	client, _, _ := selectTestCard(t, dev)
	for _, tag := range []uint{piv.ObjectCHUID, 0xfff302} {
		if !bytes.Equal(testReadObject(t, client, tag), []byte{0x53, 0x00}) {
			t.Fatalf("%X did not return a present empty object", tag)
		}
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	if err := client.PutData(0xfff302, []byte{0x53, 0x00}); err != nil {
		t.Fatal(err)
	}
	savedInfo := dev.Info()
	if savedInfo.Model != spec.Model || savedInfo.Serial != spec.Serial || savedInfo.Revision != 2 {
		t.Fatal("unexpected card identity or saved revision")
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := reopenTestCard(t, repo, "edited-card")
	if !reflect.DeepEqual(reopened.Info(), savedInfo) {
		t.Fatal("reopening changed public card information")
	}
	client, _, conn := selectTestCard(t, reopened)
	for _, tag := range []uint{piv.ObjectCHUID, 0xfff302, piv.ObjectCertDigitalSig, 0xfff30a} {
		_, err := client.GetData(tag)
		if sw, direct := piv.CommandResponseStatus(err); !direct || sw != 0x6a80 {
			t.Fatalf("%X missing status = %04X, %t, %v", tag, sw, direct, err)
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reopened.RestoreInitial(); err != nil {
		t.Fatal(err)
	}
	savedInfo.Revision++
	if !reflect.DeepEqual(reopened.Info(), savedInfo) {
		t.Fatal("restoring the initial state changed public card information other than the revision")
	}
	client, _, _ = selectTestCard(t, reopened)
	if !bytes.Equal(testReadObject(t, client, piv.ObjectCHUID), []byte{0x53, 0x00}) {
		t.Fatal("restore did not restore a present empty CHUID")
	}
}

func TestNEOUnsupportedCredentialStatus(t *testing.T) {
	dev, _ := createTestCard(t, store.NewMemory(), neoModel, "neo-card")
	_, rt, _ := selectTestCard(t, dev)
	puk, err := admin.ReadPINStatus(rt, piv.PINTypePUK)
	if err != nil || puk.RetriesLeft != adapters.UnknownRetries || puk.MaxRetries != adapters.UnknownRetries {
		t.Fatalf("PUK status = %+v, %v", puk, err)
	}
	mgm, err := admin.ReadManagementKeyStatus(rt)
	if err != nil || mgm.RetriesLeft != adapters.UnlimitedRetries || mgm.MaxRetries != adapters.UnlimitedRetries {
		t.Fatalf("management status = %+v, %v", mgm, err)
	}
}
