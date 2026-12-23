package main

import (
	"crypto/x509"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestLifecycleStopsWhenMarkerCannotBeRecorded(t *testing.T) {
	device, cfg := lifecycleFixture(t)
	before := device.Info().Revision
	calls, exchanges := 0, 0
	cfg.BeforeSensitive = func() error {
		calls++
		exchanges = len(device.Events())
		return errors.New("synthetic stop marker write failure")
	}
	tc := testCase{Stage: "S1", Slot: piv.SlotKeyManagement, Alg: piv.AlgECCP256}
	got, err := runCase(cfg, tc)
	if err == nil || got.Failure != "STOP_MARKER" || got.Step != "import" || got.Remaining != "NONE" || got.MGM != 0 {
		t.Fatalf("marker failure result = %+v, error = %v", got, err)
	}
	if calls != 1 || len(device.Events()) != exchanges || device.Info().Revision != before {
		t.Fatal("qualification continued after stop marker failure")
	}
	assertReadOnly(t, device, 0)
}

func TestLifecycleStopsAtSimulatorFault(t *testing.T) {
	for _, trial := range []struct {
		name, stage, step, remaining string
		fault                        sim.Fault
		mgm                          int
		origin                       byte
		mirror                       bool
		certificateSerial            int64
	}{
		{
			name: "import private key reply lost", stage: "S1", step: "import", remaining: "POSSIBLE_KEY",
			fault: sim.Fault{Class: sim.CommandPutDataFinal, Occurrence: 8, Point: sim.FaultDropAfterCommit},
			mgm:   1, origin: 0xAA,
		},
		{
			name: "import mirror reply lost", stage: "S1", step: "import", remaining: "POSSIBLE_KEY",
			fault: sim.Fault{Class: sim.CommandPutDataFinal, Occurrence: 9, Point: sim.FaultDropAfterCommit},
			mgm:   1, origin: 0xAA, mirror: true,
		},
		{
			name: "import management response rejected before send", stage: "S1", step: "import", remaining: "POSSIBLE_KEY",
			fault: sim.Fault{Class: sim.CommandGAResponse, Occurrence: 1, Point: sim.FaultRejectBefore},
			mgm:   1,
		},
		{
			name: "certificate A reply lost", stage: "S2", step: "install", remaining: "POSSIBLE_KEY_AND_CERTIFICATE",
			fault: sim.Fault{Class: sim.CommandPutDataFinal, Occurrence: 9, Point: sim.FaultDropAfterCommit},
			mgm:   2, origin: 0xAA, mirror: true, certificateSerial: 1,
		},
		{
			name: "certificate B reply lost", stage: "S2", step: "renew", remaining: "POSSIBLE_KEY_AND_CERTIFICATE",
			fault: sim.Fault{Class: sim.CommandPutDataFinal, Occurrence: 10, Point: sim.FaultDropAfterCommit},
			mgm:   3, origin: 0xAA, mirror: true, certificateSerial: 2,
		},
		{
			name: "PIN rejected before send", stage: "S2", step: "sign", remaining: "OWNED_KEY",
			fault: sim.Fault{Class: sim.CommandVerify, Occurrence: 1, Point: sim.FaultRejectBefore},
			mgm:   1, origin: 0xAA, mirror: true,
		},
		{
			name: "generate response lost", stage: "S3", step: "generate", remaining: "POSSIBLE_KEY",
			fault: sim.Fault{Class: sim.CommandGenerateKey, Occurrence: 1, Point: sim.FaultDropAfterCommit},
			mgm:   1, origin: 0x55,
		},
		{
			name: "cleanup management response rejected before send", stage: "S3", step: "reset-slot", remaining: "POSSIBLE_KEY",
			fault: sim.Fault{Class: sim.CommandGAResponse, Occurrence: 2, Point: sim.FaultRejectBefore},
			mgm:   2, origin: 0x55, mirror: true,
		},
	} {
		t.Run(trial.name, func(t *testing.T) {
			device, cfg := lifecycleFixture(t)
			var tc testCase
			for _, candidate := range qualificationPlan() {
				if candidate.Stage == trial.stage {
					tc = candidate
					break
				}
			}
			if tc.Slot == 0 {
				t.Fatalf("stage %s does not have an active case", trial.stage)
			}
			if err := device.InjectFault(trial.fault); err != nil {
				t.Fatal(err)
			}

			got, err := runCase(cfg, tc)
			if err == nil || got.Failure != "TRANSPORT" || got.Step != trial.step ||
				got.Remaining != trial.remaining || got.MGM != trial.mgm || got.Empty == pass || got.Cleanup == pass {
				t.Fatalf("fault run result = %+v, error = %v", got, err)
			}
			events := device.Events()
			if len(events) == 0 {
				t.Fatal("no simulator APDU events")
			}
			last := events[len(events)-1]
			if last.Fault != trial.fault.Point || last.Class != trial.fault.Class {
				t.Fatalf("last APDU = %s (%s), expected injected fault %s (%s)",
					last.Class, last.Fault, trial.fault.Class, trial.fault.Point)
			}
			wantCommit := trial.fault.Point == sim.FaultDropAfterCommit
			if committed := last.RevisionAfter > last.RevisionBefore; committed != wantCommit {
				t.Fatalf("failed APDU committed = %t, expected %t", committed, wantCommit)
			}

			// Inspect residue on a separate read-only connection after proving
			// that the qualification run itself stopped at the injected fault.
			_, err = withInventoryConnection(cfg, tc, func(session *adapters.Session, _ *guard) error {
				if _, err := readInventoryProfile(session.Client, false); err != nil {
					return err
				}
				observation, err := readSlotObservation(session.Client, tc.Slot, true)
				if err != nil {
					return err
				}
				if trial.origin == 0 {
					if !observation.empty() {
						t.Fatal("rejected creation left a nonempty slot")
					}
					return nil
				}
				wantMetadata := slotMetadata{byte(tc.Slot), 0x05, tc.Alg, trial.origin}
				if observation.keyMetadata == nil || *observation.keyMetadata != wantMetadata {
					t.Fatalf("slot metadata = %+v, expected %+v", observation.keyMetadata, wantMetadata)
				}
				if observation.mirror.emptyPublic() == trial.mirror {
					t.Fatalf("mirror empty = %t, expected %t", observation.mirror.emptyPublic(), !trial.mirror)
				}
				if trial.certificateSerial != 0 {
					for _, object := range []readReply{observation.standard, observation.mirror} {
						view, ok := observedPublicKey(object)
						if !ok {
							t.Fatal("certificate projection was unreadable")
						}
						certificate, err := x509.ParseCertificate(view.CertDER)
						if err != nil || certificate.SerialNumber.Int64() != trial.certificateSerial {
							t.Fatalf("certificate projection does not contain serial %d", trial.certificateSerial)
						}
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("reading fault residue: %v", err)
			}
			assertReadOnly(t, device, len(events))
		})
	}
}
