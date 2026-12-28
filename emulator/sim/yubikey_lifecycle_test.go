package sim_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestQualifiedYubiKeyKeyCertificateLifecycle(t *testing.T) {
	for _, tc := range []struct {
		model  string
		legacy bool
	}{
		{neoModel, true},
		{yubiKey4Model, true},
		{yubiKey543Model, false},
	} {
		t.Run(tc.model, func(t *testing.T) {
			repo := store.NewMemory()
			const id = "key-certificate-lifecycle"
			const slot = piv.SlotAuthentication
			spec := sim.Spec{Model: tc.model}
			if tc.legacy {
				spec.Slots = map[piv.Slot]sim.Slot{slot: {Key: piv.AlgECCP256, SyntheticCertificate: true}}
			}
			device, kit := createTestCardFromSpec(t, repo, id, spec)
			client, rt, _ := selectTestCard(t, device)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter := rt.Adapter.(*yubikey.Adapter)
			private := lifecycleP256Key(t)
			der := lifecycleCertificate(t, private)
			initialDER, err := client.ReadCertificate(slot)
			if tc.legacy && (err != nil || len(initialDER) == 0) {
				t.Fatalf("initial fixture certificate: %v", err)
			}
			if _, err := client.GenerateKeyPair(slot, piv.AlgECCP256); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("unauthenticated generation: %v", err)
			}
			if err := client.ImportKey(slot, piv.AlgECCP256, private, 0, 0); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("unauthenticated import: %v", err)
			}
			if err := client.PutCertificate(slot, der); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("unauthenticated certificate write: %v", err)
			}
			if tc.legacy {
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: byte(piv.SlotManagement), Le: -1}, 0x6d00)
			}
			generated, err := adapter.GenerateKey(rt.Session, slot, piv.AlgECCP256, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			got, err := adapter.ReadPublicKey(rt.Session, slot)
			if err != nil || !piv.PublicKeysEqual(got, generated) {
				t.Fatalf("read generated public key: %v", err)
			}
			assertLifecycleOrigin(t, client, slot, tc.legacy, 1)
			if err := adapter.ImportKey(rt.Session, slot, piv.AlgECCP256, private, 0, 0); err != nil {
				t.Fatal(err)
			}
			got, err = adapter.ReadPublicKey(rt.Session, slot)
			if err != nil || !piv.PublicKeysEqual(got, private.Public()) {
				t.Fatalf("read imported public key: %v", err)
			}
			assertLifecycleOrigin(t, client, slot, tc.legacy, 2)

			if err := adapter.PutCertificate(rt.Session, slot, der); err != nil {
				t.Fatalf("managed certificate write: %v", err)
			}
			gotDER, err := adapter.ReadCertificate(rt.Session, slot)
			if err != nil || !bytes.Equal(gotDER, der) {
				t.Fatalf("read certificate after managed write: %v", err)
			}
			if err := rt.Session.AuthenticateManagementKey(adapter); err != nil {
				t.Fatal(err)
			}
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf6, P1: 0xff, P2: byte(slot), Le: -1}, 0x6d00)
			var chained, persistedImport bool
			for _, event := range device.Events() {
				chained = chained || event.Class == sim.CommandPutData && event.SW == 0x9000
				persistedImport = persistedImport || event.Class == sim.CommandImportKey &&
					event.SW == 0x9000 && event.RevisionAfter == event.RevisionBefore+1
			}
			if !chained || !persistedImport {
				t.Fatal("missing successful chained certificate write or persisted import event")
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			device = reopenTestCard(t, repo, id)
			client, rt, conn := selectTestCard(t, device)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			assertLifecycleOrigin(t, client, slot, tc.legacy, 2)
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte("synthetic imported emulator key"))
			signature, err := client.SignECDSA(piv.AlgECCP256, slot, &private.PublicKey, digest[:])
			if err != nil || !ecdsa.VerifyASN1(&private.PublicKey, digest[:], signature) {
				t.Fatalf("signature with reopened imported key: %v", err)
			}
			if err := adapter.DeleteCertificate(rt.Session, slot); err != nil {
				t.Fatal(err)
			}
			if _, err := adapter.ReadCertificate(rt.Session, slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("read deleted certificate: %v", err)
			}
			got, err = adapter.ReadPublicKey(rt.Session, slot)
			if err != nil || !piv.PublicKeysEqual(got, private.Public()) {
				t.Fatalf("read public key after certificate deletion: %v", err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := device.RestoreInitial(); err != nil {
				t.Fatal(err)
			}
			_, client = selectedCard(t, device)
			gotDER, err = client.ReadCertificate(slot)
			if tc.legacy {
				if err != nil || !bytes.Equal(gotDER, initialDER) {
					t.Fatalf("restored fixture certificate: %v", err)
				}
			} else if !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("certificate after restoring initial empty slot: %v", err)
			}
		})
	}
}

func TestQualifiedLegacyYubiKeyGenerationReach(t *testing.T) {
	for _, tc := range []struct {
		model string
		neo   bool
	}{
		{neoModel, true},
		{yubiKey4Model, false},
	} {
		t.Run(tc.model, func(t *testing.T) {
			device, kit := createCard(t, store.NewMemory(), tc.model)
			checkDeviceOnCleanup(t, device)
			client, rt, _ := selectTestCard(t, device)
			adapter := rt.Adapter.(*yubikey.Adapter)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			slots := legacySlots(tc.neo)
			for _, slot := range slots {
				generated, err := adapter.GenerateKey(rt.Session, slot, piv.AlgECCP256, 0, 0)
				if err != nil {
					t.Fatalf("generate P-256 in %s: %v", slot, err)
				}
				der := issueSimulatorCertificate(t, generated)
				if err := adapter.PutCertificate(rt.Session, slot, der); err != nil {
					t.Fatalf("put certificate in %s: %v", slot, err)
				}
				gotDER, err := adapter.ReadCertificate(rt.Session, slot)
				if err != nil || !bytes.Equal(gotDER, der) {
					t.Fatalf("read certificate in %s: %v", slot, err)
				}
				cert, err := x509.ParseCertificate(gotDER)
				if err != nil || !piv.PublicKeysEqual(cert.PublicKey, generated) {
					t.Fatalf("certificate public key in %s: %v", slot, err)
				}
				got, err := adapter.ReadPublicKey(rt.Session, slot)
				if err != nil || !piv.PublicKeysEqual(got, generated) {
					t.Fatalf("read generated public key in %s: %v", slot, err)
				}
			}
			if tc.neo {
				if _, err := adapter.GenerateKey(rt.Session, 0x82, piv.AlgECCP256, 0, 0); !errors.Is(err, yubikey.ErrKeyMutationUnsupported) {
					t.Fatalf("NEO preflight for retired slot: %v", err)
				}
				if _, err := adapter.GenerateKey(rt.Session, piv.SlotAuthentication, piv.AlgECCP384, 0, 0); !errors.Is(err, yubikey.ErrP384Unsupported) {
					t.Fatalf("NEO preflight for P-384: %v", err)
				}
				if err := rt.Session.AuthenticateManagementKey(adapter); err != nil {
					t.Fatal(err)
				}
				if _, err := client.GenerateKeyPair(0x82, piv.AlgECCP256); !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
					t.Fatalf("NEO retired slot command: %v", err)
				}
			} else {
				if _, err := adapter.GenerateKey(rt.Session, 0x95, piv.AlgECCP384, 0, 0); err != nil {
					t.Fatalf("generate P-384 in last retired slot: %v", err)
				}
				events := device.Events()
				lastSequence := events[len(events)-1].Sequence
				if _, err := adapter.GenerateKey(rt.Session, piv.SlotSignature, piv.AlgRSA2048, 0, 0); !errors.Is(err, yubikey.ErrKeyMutationUnsupported) {
					t.Fatalf("YubiKey 4.2.8 RSA generation preflight: %v", err)
				}
				for _, event := range device.Events() {
					if event.Sequence > lastSequence && event.Class == sim.CommandGenerateKey {
						t.Fatal("RSA generation preflight transmitted a command")
					}
				}
			}
			if err := rt.Session.AuthenticateManagementKey(adapter); err != nil {
				t.Fatal(err)
			}
			// Exercise the firmware command on the emulated card, including
			// the 4.2.8 instruction independently of the SDK preflight.
			for _, algorithm := range []byte{piv.AlgRSA1024, piv.AlgRSA2048} {
				if _, err := client.GenerateKeyPair(slots[len(slots)-1], algorithm); err != nil {
					t.Fatalf("emulated generation of RSA algorithm %02X: %v", algorithm, err)
				}
			}
		})
	}
}

func TestQualifiedYubiKeyRejectsMalformedP256Import(t *testing.T) {
	device, kit := createCard(t, store.NewMemory(), yubiKey543Model)
	checkDeviceOnCleanup(t, device)
	_, client := selectedCard(t, device)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	valid := make([]byte, 32)
	valid[len(valid)-1] = 1
	encoded := iso7816.EncodeTLV(0x06, valid)
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"short scalar", iso7816.EncodeTLV(0x06, valid[1:])},
		{"zero scalar", iso7816.EncodeTLV(0x06, make([]byte, 32))},
		{"out of range scalar", iso7816.EncodeTLV(0x06, bytes.Repeat([]byte{0xff}, 32))},
		{"wrong tag", iso7816.EncodeTLV(0x07, valid)},
		{"duplicate PIN policy", append(bytes.Clone(encoded), byte(piv.TagPinPolicy), 1, 1, byte(piv.TagPinPolicy), 1, 2)},
		{"unexpected algorithm tag", append(bytes.Clone(encoded), 0x80, 1, piv.AlgECCP256)},
		{"trailing byte", append(bytes.Clone(encoded), 0x00)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := device.Info().Revision
			assertLifecycleStatus(t, client, &iso7816.Command{
				Ins: piv.InsImportKey, P1: piv.AlgECCP256, P2: byte(piv.SlotAuthentication), Data: tc.data, Le: -1,
			}, iso7816.SwWrongData)
			if device.Info().Revision != before {
				t.Fatal("a malformed import changed the persisted state")
			}
		})
	}
}

func lifecycleP256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	scalar := make([]byte, 32)
	scalar[len(scalar)-1] = 7
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func lifecycleCertificate(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Synthetic emulator lifecycle", Organization: []string{strings.Repeat("Test ", 48)}},
		NotBefore:    time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2099, time.January, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func assertLifecycleStatus(t *testing.T, client *piv.Client, cmd *iso7816.Command, want uint16) []byte {
	t.Helper()
	response, err := client.Execute(cmd)
	if err != nil {
		t.Fatalf("instruction %02X: %v", cmd.Ins, err)
	}
	if got := response.StatusWord(); got != want {
		t.Fatalf("instruction %02X status = %04X, want %04X", cmd.Ins, got, want)
	}
	return response.Data
}

func assertLifecycleOrigin(t *testing.T, client *piv.Client, slot piv.Slot, legacy bool, origin byte) {
	t.Helper()
	cmd := &iso7816.Command{Ins: 0xf7, P2: byte(slot), Le: -1}
	if legacy {
		assertLifecycleStatus(t, client, cmd, iso7816.SwInsNotSupported)
		return
	}
	data := assertLifecycleStatus(t, client, cmd, iso7816.SwSuccess)
	fields, err := iso7816.ParseAllTLV(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := iso7816.FindTag(fields, 0x03); got == nil || !bytes.Equal(got.Value, []byte{origin}) {
		t.Fatalf("unexpected metadata origin: %v", got)
	}
}
