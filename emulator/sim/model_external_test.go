package sim_test

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestSplitSafeNetAdapterFallbacks(t *testing.T) {
	dev, kit := createTestCard(t, store.NewMemory(), "split-mirror-only@1", "mirror-card")
	client, rt, _ := selectTestCard(t, dev)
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

	desc, err := slots.DescribeSlot(rt, piv.SlotSignature)
	if err != nil || desc.PublicKey == nil || desc.PublicKeyError != nil ||
		desc.PublicKeySource != adapters.PublicKeySourceStoredTemplate ||
		desc.CertState != adapters.SlotStateAbsent || desc.KeyState != adapters.SlotStateUnknown {
		t.Fatalf("mirror-only slot state = %+v, %v", desc, err)
	}
	const mirror = 0xfff30a
	initial := testReadObject(t, client, mirror)
	cert, ok := catalog.Builtin().Artifact("certificate-synthetic@1")
	if !ok {
		t.Fatal("fixture certificate is missing")
	}
	session := adapters.NewSession(client, adapters.WithReaderName(dev.Info().ReaderName),
		adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM()))
	if err := safenet.NewAdapter().PutCertificate(session, piv.SlotSignature, cert.Data); err != nil {
		t.Fatal(err)
	}
	observed, err := client.ReadCertificate(piv.SlotSignature)
	if err != nil || !bytes.Equal(observed, cert.Data) {
		t.Fatalf("certificate was not installed: %v", err)
	}
	if !bytes.Equal(testReadObject(t, client, mirror), initial) {
		t.Fatal("installing a standard certificate changed the standalone mirror key")
	}
}

func TestPublicImageAbsentVersusEmpty(t *testing.T) {
	cat := catalog.Builtin()
	image, err := cat.Image("fusion-public@1")
	if err != nil {
		t.Fatal(err)
	}
	image.ID = "edited-fusion@1"
	image.Cells["chuid"] = catalog.CellSpec{Format: catalog.FormatPIV53, Data: []byte{0x53, 0x00}}
	image.Cells["slot9c-cert"] = catalog.CellSpec{Format: catalog.FormatAbsent}
	kit, err := sim.FactoryCredentials(image)
	if err != nil {
		t.Fatal(err)
	}
	repo := store.NewMemory()
	dev, err := sim.Create(t.Context(), repo, "edited-card", image, kit)
	if err != nil {
		t.Fatal(err)
	}
	checkDeviceOnCleanup(t, dev)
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
	if savedInfo.ImageID != image.ID || savedInfo.ProfileID != image.ProfileID || savedInfo.Revision != 2 {
		t.Fatal("unexpected custom image metadata or saved revision")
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
	if err := reopened.RestoreImage(); err != nil {
		t.Fatal(err)
	}
	savedInfo.Revision++
	if !reflect.DeepEqual(reopened.Info(), savedInfo) {
		t.Fatal("restoring the image changed public card information other than the revision")
	}
	client, _, _ = selectTestCard(t, reopened)
	if !bytes.Equal(testReadObject(t, client, piv.ObjectCHUID), []byte{0x53, 0x00}) {
		t.Fatal("restore did not restore a present empty CHUID")
	}
}

func TestNEOUnsupportedCredentialStatus(t *testing.T) {
	dev, _ := createTestCard(t, store.NewMemory(), "neo-public@1", "neo-card")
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
