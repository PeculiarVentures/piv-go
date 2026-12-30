package sim_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKey543PutDataSize(t *testing.T) {
	repo := store.NewMemory()
	const id, tag = "put-data-size", 0x5fc107
	dev, kit := createTestCard(t, repo, yubiKey543Model, id)
	_, client := selectedCard(t, dev)
	wanted := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x41}, 3062))
	withoutLe := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x42}, 3063))
	revision, offset := dev.Info().Revision, len(dev.Events())
	assertYubiKey543Write(t, client, tag, withoutLe, iso7816.SwWrongLength)
	assertYubiKey543PutDataChain(t, dev.Events()[offset:], revision, iso7816.SwWrongLength)
	assertYubiKey543Write(t, client, tag, wanted, iso7816.SwSecurityNotSatisfied)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}

	revision, offset = dev.Info().Revision, len(dev.Events())
	assertYubiKey543Write(t, client, tag, wanted, iso7816.SwSuccess)
	assertYubiKey543PutDataChain(t, dev.Events()[offset:], revision, iso7816.SwSuccess)
	assertYubiKey543Read(t, client, tag, wanted, iso7816.SwSuccess)

	withTrailer := append(bytes.Clone(wanted), 0xff)
	for _, rejected := range [][]byte{withoutLe, withTrailer} {
		revision, offset = dev.Info().Revision, len(dev.Events())
		assertYubiKey543Write(t, client, tag, rejected, iso7816.SwWrongLength)
		assertYubiKey543PutDataChain(t, dev.Events()[offset:], revision, iso7816.SwWrongLength)
		assertYubiKey543Read(t, client, tag, wanted, iso7816.SwSuccess)
	}
	revision, offset = dev.Info().Revision, len(dev.Events())
	assertYubiKey543WriteWithoutLe(t, client, tag, withoutLe, iso7816.SwSuccess)
	assertYubiKey543PutDataChain(t, dev.Events()[offset:], revision, iso7816.SwSuccess)
	withTrailer = append(bytes.Clone(withoutLe), 0xff)
	assertYubiKey543WriteWithoutLe(t, client, tag, withTrailer, iso7816.SwWrongLength)
	assertYubiKey543Read(t, client, tag, withoutLe, iso7816.SwSuccess)
	version := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
	if !bytes.Equal(version, []byte{5, 4, 3}) {
		t.Fatalf("GET VERSION after PUT DATA = %X, want 050403", version)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	dev = reopenTestCard(t, repo, id)
	_, client = selectedCard(t, dev)
	assertYubiKey543Read(t, client, tag, withoutLe, iso7816.SwSuccess)
}

func TestYubiKey543PutDataSizeBeforeSelectorAndAuthorization(t *testing.T) {
	dev, kit := createTestCard(t, store.NewMemory(), yubiKey543Model, "put-data-length-precedence")
	_, client := selectedCard(t, dev)
	// The four-byte 5C selector plus this 3068-byte object fills the limit.
	refusedObject := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x42}, 3064))
	malformedObject := bytes.Repeat([]byte{0xff}, 3067)
	check := func(refusedStatus uint16) {
		t.Helper()
		revision := dev.Info().Revision
		assertYubiKey543WriteWithoutLe(t, client, 0x0101, refusedObject, refusedStatus)
		assertYubiKey543Write(t, client, 0x0101, refusedObject, iso7816.SwWrongLength)
		assertYubiKey543Write(t, client, 0x5fc107, malformedObject, iso7816.SwWrongLength)
		if got := dev.Info().Revision; got != revision {
			t.Fatalf("revision after refused writes = %d, want %d", got, revision)
		}
		assertYubiKey543Read(t, client, 0x0101, nil, iso7816.SwFileNotFound)
	}
	check(iso7816.SwSecurityNotSatisfied)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	check(iso7816.SwWrongData)
}

func assertYubiKey543WriteWithoutLe(t *testing.T, client *piv.Client, tag uint, value []byte, status uint16) {
	t.Helper()
	data := append(iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(tag)), value...)
	cmd := &iso7816.Command{Cla: 0x10, Ins: 0xdb, P1: 0x3f, P2: 0xff, Le: -1}
	const fragmentSize = 216
	for len(data) > fragmentSize {
		cmd.Data = data[:fragmentSize]
		assertLifecycleStatus(t, client, cmd, iso7816.SwSuccess)
		data = data[fragmentSize:]
	}
	cmd.Cla, cmd.Data = 0x00, data
	assertLifecycleStatus(t, client, cmd, status)
}

func TestYubiKey543PutDataTrailingBytes(t *testing.T) {
	repo := store.NewMemory()
	const id, tag = "put-data-trailer", 0x5fc10c
	dev, kit := createTestCard(t, repo, yubiKey543Model, id)
	_, client := selectedCard(t, dev)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	objects := [][]byte{
		iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x41}, 128)),
		iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x42}, 256)),
		{0x53, 1, 0x42},
	}
	for _, wanted := range objects {
		assertYubiKey543Write(t, client, tag, wanted, iso7816.SwSuccess)
		assertYubiKey543Read(t, client, tag, wanted, iso7816.SwSuccess)
		assertYubiKey543Write(t, client, tag, []byte{0x53, 0}, iso7816.SwSuccess)
		assertYubiKey543Read(t, client, tag, nil, iso7816.SwFileNotFound)
		assertYubiKey543Write(t, client, tag, append(bytes.Clone(wanted), 0xaa), iso7816.SwSuccess)
		assertYubiKey543Read(t, client, tag, wanted, iso7816.SwSuccess)
	}
	for _, invalid := range [][]byte{
		{0x53, 0x02, 0x42},
		{0x53, 0x81, 0x01, 0x42},
		{0x53, 0x82, 0x00, 0x01, 0x42},
		{0x53, 0x82, 0x01},
	} {
		assertYubiKey543Write(t, client, tag, invalid, iso7816.SwWrongData)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	dev = reopenTestCard(t, repo, id)
	_, client = selectedCard(t, dev)
	assertYubiKey543Read(t, client, tag, objects[len(objects)-1], iso7816.SwSuccess)
}

func TestYubiKey543PutCertificateSize(t *testing.T) {
	repo := store.NewMemory()
	const id, slot = "put-certificate-size", piv.SlotSignature
	dev, kit := createTestCard(t, repo, yubiKey543Model, id)
	_, client := selectedCard(t, dev)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	wanted, tooLarge := yubiKey543BoundaryCertificates(t)
	readCertificate := func() {
		t.Helper()
		got, err := client.ReadCertificate(slot)
		if err != nil || !bytes.Equal(got, wanted) {
			t.Fatalf("ReadCertificate %s did not return the saved DER: %v", slot, err)
		}
	}

	revision, offset := dev.Info().Revision, len(dev.Events())
	if err := client.PutCertificate(slot, wanted); err != nil {
		t.Fatalf("PutCertificate with 3066-byte object: %v", err)
	}
	assertYubiKey543PutDataChain(t, dev.Events()[offset:], revision, iso7816.SwSuccess)
	readCertificate()

	revision, offset = dev.Info().Revision, len(dev.Events())
	if err := client.PutCertificate(slot, tooLarge); !iso7816.IsStatus(err, iso7816.SwWrongLength) {
		t.Fatalf("PutCertificate with 3067-byte object = %v, want 6700", err)
	}
	assertYubiKey543PutDataChain(t, dev.Events()[offset:], revision, iso7816.SwWrongLength)
	readCertificate()
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	dev = reopenTestCard(t, repo, id)
	_, client = selectedCard(t, dev)
	readCertificate()
}

func TestYubiKey543ReadsSnapshotWithOversizedObject(t *testing.T) {
	repo := store.NewMemory()
	const id = "oversized-object-snapshot"
	// Like a version 3 snapshot written before enforcing the APDU limit,
	// this card has a previously stored object larger than either write form allows.
	value := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x41}, 3064))
	dev, kit := createTestCardFromSpec(t, repo, id, sim.Spec{
		Model: yubiKey543Model, Objects: map[uint][]byte{piv.ObjectCHUID: value},
	})
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	assertYubiKey543PriorCellLayout(t, repo, id)
	dev = reopenTestCard(t, repo, id)
	_, client := selectedCard(t, dev)
	assertYubiKey543Read(t, client, piv.ObjectCHUID, value, iso7816.SwSuccess)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	assertYubiKey543Write(t, client, 0x5fff02, []byte{0x53, 1, 0x42}, iso7816.SwSuccess)
	assertYubiKey543Read(t, client, piv.ObjectCHUID, value, iso7816.SwSuccess)
}

func TestYubiKey57PutDataRetainsExistingSizeBehavior(t *testing.T) {
	for _, model := range []string{yubiKey573Model, yubiKey574Model} {
		t.Run(model, func(t *testing.T) {
			dev, kit := createTestCard(t, store.NewMemory(), model, "put-data-size")
			_, client := selectedCard(t, dev)
			if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES192, kit.MGM()); err != nil {
				t.Fatal(err)
			}
			value := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x41}, 3063))
			assertYubiKey543Write(t, client, piv.ObjectCHUID, value, iso7816.SwSuccess)
			assertYubiKey543Read(t, client, piv.ObjectCHUID, value, iso7816.SwSuccess)
			assertYubiKey543Write(t, client, piv.ObjectCHUID, append(bytes.Clone(value), 0xff), iso7816.SwWrongData)
		})
	}
}

func assertYubiKey543PutDataChain(t *testing.T, events []sim.Event, revision uint64, finalSW uint16) {
	t.Helper()
	const frames = 15 // The SDK sends fourteen 216-byte fragments and one final fragment.
	if len(events) != frames {
		t.Fatalf("PUT DATA exchanged %d APDUs, want %d", len(events), frames)
	}
	for i, event := range events {
		wantClass, wantSW, wantRevision := sim.CommandPutData, uint16(iso7816.SwSuccess), revision
		if i == frames-1 {
			wantClass, wantSW = sim.CommandPutDataFinal, finalSW
			if finalSW == iso7816.SwSuccess {
				wantRevision++
			}
		}
		if event.Class != wantClass || event.SW != wantSW || event.RevisionBefore != revision || event.RevisionAfter != wantRevision {
			t.Fatalf("PUT DATA frame %d = %s %04X with revision %d to %d, want %s %04X with revision %d to %d",
				i+1, event.Class, event.SW, event.RevisionBefore, event.RevisionAfter, wantClass, wantSW, revision, wantRevision)
		}
	}
}

func yubiKey543BoundaryCertificates(t *testing.T) ([]byte, []byte) {
	t.Helper()
	// Ed25519 signatures have a fixed size, so the extension can pad the
	// DER precisely while keeping a real P-256 leaf public key.
	issuerKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "Synthetic PIV issuer"}, PublicKey: issuerKey.Public()}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic PIV certificate"},
		NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(1900000000, 0),
	}
	public := lifecycleP256Key(t).Public()
	issue := func(padding int) []byte {
		t.Helper()
		value, err := asn1.Marshal(make([]byte, padding))
		if err != nil {
			t.Fatal(err)
		}
		leaf.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: value}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, public, issuerKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	const probePadding = 2500
	const maxDER = 3053 // PUT DATA adds 13 bytes for the 53, 70, 71 and FE TLVs.
	padding := probePadding + maxDER - len(issue(probePadding))
	wanted, tooLarge := issue(padding), issue(padding+1)
	if len(wanted) != maxDER || len(tooLarge) != maxDER+1 {
		t.Fatalf("certificate fixtures are %d and %d bytes, want %d and %d", len(wanted), len(tooLarge), maxDER, maxDER+1)
	}
	for _, der := range [][]byte{wanted, tooLarge} {
		if _, err := x509.ParseCertificate(der); err != nil {
			t.Fatalf("parse certificate fixture: %v", err)
		}
	}
	return wanted, tooLarge
}
