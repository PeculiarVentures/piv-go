package sim_test

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"fmt"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestFusionRetiredCertificateLifecycle(t *testing.T) {
	targets := fusionRetiredImportTargets()
	neighborFixtures := [2]fusionImportFixture{
		newFusionECFixture(t, piv.AlgECCP256, elliptic.P256()),
		newFusionECFixture(t, piv.AlgECCP384, elliptic.P384()),
	}
	foreign := fusionTestCertificate(t, neighborFixtures[0].public)
	for _, tc := range []struct {
		name      string
		algorithm byte
		curve     elliptic.Curve
		rsaBits   int
	}{
		{"P-256", piv.AlgECCP256, elliptic.P256(), 0},
		{"P-384", piv.AlgECCP384, elliptic.P384(), 0},
		{"RSA-2048", piv.AlgRSA2048, nil, 2048},
		{"RSA-3072", piv.AlgRSA3072, nil, 3072},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var fixture fusionImportFixture
			if tc.curve != nil {
				fixture = newFusionECFixture(t, tc.algorithm, tc.curve)
			} else {
				fixture = newFusionRSAFixture(t, tc.algorithm, tc.rsaBits)
			}
			first := fusionTestCertificate(t, fixture.public)
			renewed := fusionTestCertificateWithSerial(t, fixture.public, 2)
			for i, target := range targets {
				t.Run(target.slot.String(), func(t *testing.T) {
					t.Parallel()
					var neighbors []fusionCertificateNeighbor
					for j, index := range []int{i - 1, i + 1} {
						if index >= 0 && index < len(targets) {
							neighbors = append(neighbors, fusionCertificateNeighbor{targets[index], neighborFixtures[j]})
						}
					}
					testFusionRetiredCertificateLifecycle(t, target, fixture, neighbors, first, renewed, foreign)
				})
			}
		})
	}
}

type fusionCertificateNeighbor struct {
	target  fusionImportTarget
	fixture fusionImportFixture
}

type fusionCertificateAPDUCounter struct{ count int }

func (c *fusionCertificateAPDUCounter) LogAPDU(piv.APDUEvent) { c.count++ }

func testFusionRetiredCertificateLifecycle(t *testing.T, target fusionImportTarget, fixture fusionImportFixture,
	neighbors []fusionCertificateNeighbor, first, renewed, foreign []byte,
) {
	t.Helper()
	const id = "fusion-retired-certificate"
	slot := target.slot
	standard := piv.ObjectCertRetiredKeyMgmtBase + uint(slot-0x82)
	repo := store.NewMemory()
	device, kit := createTestCard(t, repo, "fusion-public@1", id)
	conn, client := selectedCard(t, device)
	var apduLogs fusionCertificateAPDUCounter
	openSession := func() *adapters.Session {
		return adapters.NewSession(piv.NewClient(piv.WithAPDULogger(conn, &apduLogs)),
			adapters.WithReaderName(device.Info().ReaderName),
			adapters.WithManagementCredentials(piv.AlgAES128, kit.MGM()),
		)
	}
	session := openSession()
	adapter := safenet.NewAdapter()
	importKey := func(slot piv.Slot, fixture fusionImportFixture) {
		t.Helper()
		if err := adapter.ImportKey(session, slot, fixture.algorithm, fixture.private, piv.PinPolicyDefault, piv.TouchPolicyDefault); err != nil {
			t.Fatalf("import key into slot %s: %v", slot, err)
		}
	}
	importKey(slot, fixture)
	for _, neighbor := range neighbors {
		importKey(neighbor.target.slot, neighbor.fixture)
	}
	reopen := func() {
		t.Helper()
		if err := device.Close(); err != nil {
			t.Fatal(err)
		}
		device = reopenTestCard(t, repo, id)
		conn, client = selectedCard(t, device)
		session = openSession()
	}
	observe := func(stage string, wantWrite bool, run func()) {
		t.Helper()
		before := device.Info()
		beforeEvents := len(device.Events())
		run()
		after := device.Info()
		if after.DroppedEvents != before.DroppedEvents {
			t.Fatalf("%s lost simulator events", stage)
		}
		checkFusionCertificateCommands(t, stage, device.Events()[beforeEvents:], standard, target.mirror, wantWrite)
		wantRevision := before.Revision
		if wantWrite {
			wantRevision++
		}
		if after.Revision != wantRevision {
			t.Fatalf("%s made %d persistent changes, want %d", stage,
				after.Revision-before.Revision, wantRevision-before.Revision)
		}
	}
	apply := func(stage string, der []byte) (bool, error) {
		t.Helper()
		before := apduLogs.count
		changed, err := adapter.ApplyCertificateChange(session, slot, der)
		if apduLogs.count != before {
			t.Fatalf("%s emitted raw APDU logs", stage)
		}
		return changed, err
	}
	checkState := func(stage string, wantDER []byte, wantRecovered bool) {
		t.Helper()
		der, err := adapter.ReadCertificate(session, slot)
		if wantDER == nil {
			if len(der) != 0 || !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("%s certificate should be absent: %v", stage, err)
			}
		} else if err != nil || !bytes.Equal(der, wantDER) {
			t.Fatalf("%s certificate DER differs from input: %v", stage, err)
		}
		public, err := adapter.ReadPublicKey(session, slot)
		if err != nil || !piv.PublicKeysEqual(public, fixture.public) {
			t.Fatalf("%s public key differs from the imported key: %v", stage, err)
		}
		data := testReadObject(t, client, standard)
		if mirror := testReadObject(t, client, target.mirror); !bytes.Equal(data, mirror) {
			t.Fatalf("%s standard and mirror object differ", stage)
		}
		if wantDER == nil {
			key, recovered, err := piv.ParsePublicKeyObjectWithProvenance(data)
			if err != nil || recovered != wantRecovered || !piv.PublicKeysEqual(key, fixture.public) {
				t.Fatalf("%s key template mismatch: recovered=%t, error=%v", stage, recovered, err)
			}
		} else if der, err := piv.ParseCertificateObjectDER(data); err != nil || !bytes.Equal(der, wantDER) {
			t.Fatalf("%s shared object certificate DER differs from input: %v", stage, err)
		}
		if err := client.VerifyPIN(kit.PIN()); err != nil {
			t.Fatal(err)
		}
		if err := checkFusionSignature(client, fixture.algorithm, slot, fixture.public); err != nil {
			t.Fatalf("%s signing with the original key: %v", stage, err)
		}
		for _, neighbor := range neighbors {
			neighborSlot := neighbor.target.slot
			neighborStandard := piv.ObjectCertRetiredKeyMgmtBase + uint(neighborSlot-0x82)
			for _, tag := range []uint{neighborStandard, neighbor.target.mirror} {
				if data := testReadObject(t, client, tag); !bytes.Equal(data, neighbor.fixture.canonicalMirror) {
					t.Fatalf("%s changed neighbor %s object %06X", stage, neighborSlot, tag)
				}
			}
			if err := checkFusionSignature(client, neighbor.fixture.algorithm, neighborSlot, neighbor.fixture.public); err != nil {
				t.Fatalf("%s signing with neighbor %s key: %v", stage, neighborSlot, err)
			}
		}
	}

	reopen()
	if slot == 0x83 {
		observe("mismatched certificate", false, func() {
			changed, err := apply("mismatched certificate", foreign)
			var operation *piv.OperationError
			if changed || !errors.Is(err, adapters.ErrCertificateKeyMismatch) || !errors.As(err, &operation) || operation.Outcome != piv.NotSent {
				t.Fatalf("mismatched certificate: changed=%t, error=%v", changed, err)
			}
		})
	}
	checkState("after key import", nil, false)
	for _, step := range []struct {
		name    string
		der     []byte
		changed bool
	}{
		{"install", first, true},
		{"identical install", first, false},
		{"renew", renewed, true},
		{"remove", nil, true},
		{"already removed", nil, false},
		{"reinstall", first, true},
	} {
		observe(step.name+" preview", false, func() {
			needed, err := adapter.CertificateChangeNeeded(session, slot, step.der)
			if err != nil || needed != step.changed {
				t.Fatalf("%s preview: needed=%t, error=%v", step.name, needed, err)
			}
		})
		observe(step.name, step.changed, func() {
			changed, err := apply(step.name, step.der)
			if err != nil || changed != step.changed {
				t.Fatalf("%s: changed=%t, error=%v", step.name, changed, err)
			}
		})
		reopen()
		checkState(step.name, step.der, step.der == nil)
	}
}

func checkFusionCertificateCommands(t *testing.T, stage string, events []sim.Event, standard, mirror uint, wantWrite bool) {
	t.Helper()
	standardSelector, mirrorSelector := fmt.Sprintf("%06X", standard), fmt.Sprintf("%06X", mirror)
	var writes, challenges, responses int
	for _, event := range events {
		switch event.Class {
		case sim.CommandPutData:
			if !wantWrite || event.SW != iso7816.SwSuccess {
				t.Fatalf("%s sent an unexpected chained PUT DATA", stage)
			}
		case sim.CommandPutDataFinal:
			writes++
			if event.SW != iso7816.SwSuccess || event.Selector != standardSelector && event.Selector != mirrorSelector {
				t.Fatalf("%s wrote object %s with status %04X", stage, event.Selector, event.SW)
			}
		case sim.CommandGAChallenge:
			challenges++
		case sim.CommandGAResponse:
			responses++
		case sim.CommandGenerateKey, sim.CommandImportKey, sim.CommandDeleteKey, sim.CommandSign, sim.CommandKeyAgreement, sim.CommandVerify:
			t.Fatalf("%s sent unexpected %s command", stage, event.Class)
		}
	}
	want := 0
	if wantWrite {
		want = 1
	}
	if writes != want || challenges != want || responses != want {
		t.Fatalf("%s sent %d writes, %d authentication challenges and %d responses, want %d each",
			stage, writes, challenges, responses, want)
	}
}
