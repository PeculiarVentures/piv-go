package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionIncompleteP384Generation(t *testing.T) {
	const id = "fusion-incomplete-p384"
	target := fusionPrimaryImportTargets[0]
	repo := store.NewMemory()
	dev, kit := createTestCard(t, repo, fusionModel, id)
	client, runtime, conn := selectTestCard(t, dev)
	adapter := runtime.Adapter.(*safenet.Adapter)
	adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(runtime.Session)
	neighbor, err := adapter.GenerateKey(runtime.Session, piv.SlotSignature, piv.AlgECCP256, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Reproduce preparation that clears both public views but omits the six
	// curve parameter writes.
	if err := runtime.Session.AuthenticateManagementKey(adapter); err != nil {
		t.Fatal(err)
	}
	fusionImportPut(t, conn, target.mirror, []byte{0x53, 0}, 0x9000)
	fusionImportPut(t, conn, piv.ObjectCertPIVAuth, []byte{0x53, 0}, 0x9000)
	before := dev.Info().Revision
	if key, err := client.GenerateKeyPair(target.slot, piv.AlgECCP384); key != nil || !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("unprepared GENERATE returned a key or unexpected error: %v", err)
	}
	if dev.Info().Revision != before+1 {
		t.Fatal("the refusal did not persist the incomplete container")
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}

	dev = reopenTestCard(t, repo, id)
	client, runtime, conn = selectTestCard(t, dev)
	adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(runtime.Session)
	selectFusionAdmin(t, conn)
	fusionImportMetadata(t, conn, target.generation, 0x04, piv.AlgECCP384, 0)
	assertFusionObjectPair(t, client, piv.ObjectCertPIVAuth, target.mirror, false)
	if state, err := adapter.FusionSlotStatus(runtime.Session, target.slot); state != adapters.SlotStateUnknown || !errors.Is(err, safenet.ErrFusionSlotMetadataInvalid) {
		t.Fatalf("incomplete container classified %q, %v", state, err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Authenticate(piv.AlgECCP384, target.slot, make([]byte, 48)); !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
		t.Fatalf("incomplete container allowed signing or returned unexpected error: %v", err)
	}

	if err := runtime.Session.AuthenticateManagementKey(adapter); err != nil {
		t.Fatal(err)
	}
	before = dev.Info().Revision
	fixture := newFusionECFixture(t, piv.AlgECCP384, elliptic.P384())
	last := len(fixture.components) - 1
	for _, component := range fixture.components[:last] {
		fusionImportPut(t, conn, target.generation, component.encode(fixture.algorithm), iso7816.SwSuccess)
	}
	fusionImportPut(t, conn, target.generation, fixture.components[last].encode(fixture.algorithm), iso7816.SwConditionsNotMet)
	if dev.Info().Revision != before {
		t.Fatal("direct import changed the incomplete container")
	}
	fusionImportMetadata(t, conn, target.generation, 0x04, piv.AlgECCP384, 0)
	assertFusionObjectPair(t, client, piv.ObjectCertPIVAuth, target.mirror, false)

	result, err := adapter.ResetSlotWithResult(runtime.Session, target.slot)
	if err != nil || result.Outcome != adapters.KeyDeletionPhysical {
		t.Fatalf("reset of incomplete slot: %+v, %v", result, err)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	dev = reopenTestCard(t, repo, id)
	client, runtime, conn = selectTestCard(t, dev)
	adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(runtime.Session)
	selectFusionAdmin(t, conn)
	fusionImportMetadata(t, conn, target.generation, 0x03, 0xff, 0)
	assertFusionObjectPair(t, client, piv.ObjectCertPIVAuth, target.mirror, false)

	key, err := adapter.GenerateKey(runtime.Session, target.slot, piv.AlgECCP384, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fusionImportMetadata(t, conn, target.generation, 0x05, piv.AlgECCP384, 0x55)
	assertFusionObjectPair(t, client, piv.ObjectCertPIVAuth, target.mirror, true)

	// An unprepared command against an occupied slot preserves its key and
	// its public object as well as the independent key in 9C.
	if err := runtime.Session.AuthenticateManagementKey(adapter); err != nil {
		t.Fatal(err)
	}
	before = dev.Info().Revision
	if _, err := client.GenerateKeyPair(target.slot, piv.AlgECCP384); !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("unprepared GENERATE against the occupied slot: %v", err)
	}
	if dev.Info().Revision != before {
		t.Fatal("generation refusal changed an occupied slot")
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	if err := checkFusionSignature(client, piv.AlgECCP384, target.slot, key); err != nil {
		t.Fatalf("sign with the recovered slot: %v", err)
	}
	if err := checkFusionSignature(client, piv.AlgECCP256, piv.SlotSignature, neighbor); err != nil {
		t.Fatalf("sign with the neighboring slot: %v", err)
	}
}

func TestFusionP384GenerationRequiresCompleteCurveParameters(t *testing.T) {
	dev, kit := createTestCard(t, store.NewMemory(), fusionModel, "fusion-p384-parameters")
	conn, client := selectedCard(t, dev)
	fusionImportAuthenticate(t, conn, kit.MGM())
	fixture := newFusionECFixture(t, piv.AlgECCP384, elliptic.P384())
	writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:5])
	if _, err := client.GenerateKeyPair(fusionImportSlot, fixture.algorithm); !iso7816.IsStatus(err, iso7816.SwWrongData) {
		t.Fatalf("P-384 generation with only five parameters: %v", err)
	}
	writeFusionImportComponents(t, conn, fixture.algorithm, fixture.components[:6])
	key, err := client.GenerateKeyPair(fusionImportSlot, fixture.algorithm)
	if err != nil {
		t.Fatal(err)
	}
	if algorithm, err := piv.PublicKeyAlgorithm(key); err != nil || algorithm != fixture.algorithm {
		t.Fatalf("generated algorithm %02X, want %02X (%v)", algorithm, fixture.algorithm, err)
	}
}

func TestFusionGenerationRequiresMatchingECAlgorithm(t *testing.T) {
	for _, tc := range []struct {
		name              string
		curve             elliptic.Curve
		setupAlgorithm    byte
		generateAlgorithm byte
		status            uint16
	}{
		{"P-256 setup for P-384", elliptic.P256(), piv.AlgECCP256, piv.AlgECCP384, iso7816.SwWrongData},
		{"P-384 setup for P-256", elliptic.P384(), piv.AlgECCP384, piv.AlgECCP256, iso7816.SwConditionsNotMet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev, kit := createTestCard(t, store.NewMemory(), fusionModel, "fusion-mismatched-curve")
			conn, client := selectedCard(t, dev)
			fusionImportAuthenticate(t, conn, kit.MGM())
			fixture := newFusionECFixture(t, tc.setupAlgorithm, tc.curve)
			writeFusionImportComponents(t, conn, tc.setupAlgorithm, fixture.components[:6])

			key, err := client.GenerateKeyPair(fusionImportSlot, tc.generateAlgorithm)
			if key != nil || !iso7816.IsStatus(err, tc.status) {
				t.Fatalf("mismatched GENERATE returned key=%t, error=%v, want status %04X", key != nil, err, tc.status)
			}
		})
	}
}

func TestFusionRSAGenerationHardwareFailures(t *testing.T) {
	for _, tc := range []struct {
		name      string
		target    fusionImportTarget
		algorithm byte
		fault     sim.FaultPoint
		status    uint16
		committed bool
	}{
		{"RSA-2048 lost response", fusionPrimaryImportTargets[0], piv.AlgRSA2048, sim.FaultDropAfterCommit, 0, true},
		{"RSA-2048 injected status", fusionPrimaryImportTargets[0], piv.AlgRSA2048, sim.FaultReplyStatus, 0x6a80, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "fusion-rsa-generation"
			repo := store.NewMemory()
			dev, kit := createTestCard(t, repo, fusionModel, id)
			_, runtime, _ := selectTestCard(t, dev)
			adapter := runtime.Adapter.(*safenet.Adapter)
			adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(runtime.Session)
			if tc.fault != "" {
				if err := dev.InjectFault(sim.Fault{Class: sim.CommandGenerateKey, Point: tc.fault, Occurrence: 1, SW: tc.status}); err != nil {
					t.Fatal(err)
				}
			}
			key, err := adapter.GenerateKey(runtime.Session, tc.target.slot, tc.algorithm, 0, 0)
			var mutation *adapters.SlotMutationError
			if key != nil || !errors.As(err, &mutation) || mutation.Stage != adapters.StageGenerateKey {
				t.Fatalf("generation did not fail at the command: %v", err)
			}
			if tc.committed {
				if _, ok := iso7816.StatusWordFromError(err); ok || !errors.Is(err, sim.ErrTransport) {
					t.Fatalf("lost response produced an unexpected error: %v", err)
				}
			} else if status, ok := piv.CommandResponseStatus(err); !ok || status != tc.status || errors.Is(err, iso7816.ErrNotTransmitted) {
				t.Fatalf("refusal status = %04X, %v, want %04X", status, err, tc.status)
			}
			events := dev.Events()
			event := events[len(events)-1]
			if event.Class != sim.CommandGenerateKey || event.Fault != tc.fault || event.SW != tc.status ||
				(event.RevisionAfter > event.RevisionBefore) != tc.committed {
				t.Fatalf("unexpected GENERATE event: %+v", event)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}

			dev = reopenTestCard(t, repo, id)
			client, runtime, conn := selectTestCard(t, dev)
			selectFusionAdmin(t, conn)
			status, algorithm, origin := byte(0x03), byte(0xff), byte(0x00)
			if tc.committed {
				status, algorithm, origin = 0x05, tc.algorithm, 0x55
			}
			fusionImportMetadata(t, conn, tc.target.generation, status, algorithm, origin)
			standard, err := piv.ObjectIDForSlot(tc.target.slot)
			if err != nil {
				t.Fatal(err)
			}
			assertFusionObjectPair(t, client, standard, tc.target.mirror, false)
			generated, err := adapter.FusionGeneratedSlotPublicObjectsAbsent(t.Context(), runtime.Session, tc.target.slot, tc.algorithm)
			if err != nil || generated != tc.committed {
				t.Fatalf("reopened generation evidence = %t, %v, want %t", generated, err, tc.committed)
			}
		})
	}
}

func TestFusionManagedRSA1024GenerationPreservesPublicObjects(t *testing.T) {
	const id = "fusion-managed-rsa1024"
	const slot = piv.SlotAuthentication
	const standard, mirror = piv.ObjectCertPIVAuth, 0xFFF305
	repo := store.NewMemory()
	dev, kit := createTestCard(t, repo, fusionModel, id)
	client, runtime, _ := selectTestCard(t, dev)
	adapter := runtime.Adapter.(*safenet.Adapter)
	adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(runtime.Session)
	publicKey, err := adapter.GenerateKey(runtime.Session, slot, piv.AlgECCP256, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cert := fusionTestCertificate(t, publicKey)
	if err := adapter.PutCertificate(runtime.Session, slot, cert); err != nil {
		t.Fatal(err)
	}
	standardBefore := testReadObject(t, client, standard)
	mirrorBefore := testReadObject(t, client, mirror)
	if !bytes.Contains(standardBefore, cert) || !bytes.Contains(mirrorBefore, cert) {
		t.Fatal("expected a certificate in both public objects before generation")
	}
	revision := dev.Info().Revision
	assertRefusal := func(err error, eventsBefore int) {
		t.Helper()
		var mutation *adapters.SlotMutationError
		if !errors.Is(err, safenet.ErrFusionRSA1024GenerationUnsupported) || errors.As(err, &mutation) {
			t.Fatalf("expected host policy refusal, got %v", err)
		}
		for _, event := range dev.Events()[eventsBefore:] {
			if event.Header != nil && event.Class != sim.CommandSelect {
				t.Fatalf("generation preflight sent an unexpected APDU: %+v", event)
			}
		}
		if got := dev.Info().Revision; got != revision {
			t.Fatalf("generation preflight changed revision from %d to %d", revision, got)
		}
	}

	eventsBefore := len(dev.Events())
	key, err := adapter.GenerateKey(runtime.Session, slot, piv.AlgRSA1024, 0, 0)
	if key != nil {
		t.Fatal("managed RSA-1024 generation returned a key")
	}
	assertRefusal(err, eventsBefore)
	eventsBefore = len(dev.Events())
	err = adapter.PrepareGenerateKey(runtime.Session, slot, piv.AlgRSA1024)
	assertRefusal(err, eventsBefore)
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}

	dev = reopenTestCard(t, repo, id)
	client, _, _ = selectTestCard(t, dev)
	if !bytes.Equal(testReadObject(t, client, standard), standardBefore) ||
		!bytes.Equal(testReadObject(t, client, mirror), mirrorBefore) || dev.Info().Revision != revision {
		t.Fatal("reopened card has different public objects or revision after generation refusal")
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	if err := checkFusionSignature(client, piv.AlgECCP256, slot, publicKey); err != nil {
		t.Fatalf("the original P-256 key could not verify a fresh signature: %v", err)
	}
}

func TestFusionRSA1024GenerationPreservesSlots(t *testing.T) {
	for _, target := range fusionPrimaryImportTargets {
		t.Run(target.slot.String(), func(t *testing.T) {
			dev, kit := createTestCard(t, store.NewMemory(), fusionModel, "fusion-rsa1024")
			client, runtime, conn := selectTestCard(t, dev)
			adapter := runtime.Adapter.(*safenet.Adapter)
			adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM())(runtime.Session)
			cmd := iso7816.Command{Ins: 0x47, P2: byte(target.slot), Data: []byte{0xac, 3, 0x80, 1, piv.AlgRSA1024}, Le: 256}
			fusionImportExchange(t, conn, cmd.Bytes(), iso7816.SwSecurityNotSatisfied, 0)
			if err := runtime.Session.AuthenticateManagementKey(adapter); err != nil {
				t.Fatal(err)
			}
			cmd.P1 = 1
			fusionImportExchange(t, conn, cmd.Bytes(), iso7816.SwIncorrectP1P2, 0)
			cmd.P1 = 0
			standard, err := piv.ObjectIDForSlot(target.slot)
			if err != nil {
				t.Fatal(err)
			}
			assertRefused := func() {
				t.Helper()
				before := dev.Info().Revision
				fusionImportExchange(t, conn, cmd.Bytes(), iso7816.SwWrongData, 0)
				events := dev.Events()
				event := events[len(events)-1]
				if dev.Info().Revision != before || event.Kind != "apdu" || event.Class != sim.CommandGenerateKey ||
					event.Fault != "" || event.RevisionBefore != before || event.RevisionAfter != before || len(event.CounterChanges) != 0 {
					t.Fatalf("RSA-1024 refusal changed the card or misreported the reply: %+v", event)
				}
			}
			assertRefused()
			selectFusionAdmin(t, conn)
			fusionImportMetadata(t, conn, target.generation, 0x03, 0xff, 0)
			assertFusionObjectPair(t, client, standard, target.mirror, false)

			key, err := adapter.GenerateKey(runtime.Session, target.slot, piv.AlgECCP256, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := runtime.Session.AuthenticateManagementKey(adapter); err != nil {
				t.Fatal(err)
			}
			assertRefused()
			fusionImportMetadata(t, conn, target.generation, 0x05, piv.AlgECCP256, 0x55)
			assertFusionObjectPair(t, client, standard, target.mirror, true)
			stored, err := adapter.ReadPublicKey(runtime.Session, target.slot)
			if err != nil || !piv.PublicKeysEqual(stored, key) {
				t.Fatalf("public key changed after RSA-1024 refusal: %v", err)
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			if err := checkFusionSignature(client, piv.AlgECCP256, target.slot, key); err != nil {
				t.Fatalf("existing key could not sign after RSA-1024 refusal: %v", err)
			}
		})
	}
}
