package main

import (
	"testing"
)

func TestFeatureQualificationStages(t *testing.T) {
	for _, firmware := range []string{"5.7.3", "5.7.4"} {
		for _, stage := range []string{"S1", "S3", "S4", "S6"} {
			t.Run(firmware+"/"+stage, func(t *testing.T) {
				r := testFirmware(t, stage, firmware)
				var err error
				switch stage {
				case "S1":
					err = r.diagnosticsStage()
				case "S3":
					err = r.reselectStage()
				case "S4":
					err = r.attestStage()
				case "S6":
					err = r.resetStage()
				}
				if err != nil {
					t.Fatalf("stage: %v rows=%+v phase=%s", err, r.rows, r.phase)
				}
				if len(r.owned) != 0 || len(r.pending) != 0 {
					t.Fatal("temporary key material remains")
				}
				for _, row := range r.rows {
					if row.Outcome != "PASS" && !(stage == "S6" && row.Outcome == "SKIPPED" && row.Failure == "UNMODELED") {
						t.Fatalf("row %+v", row)
					}
				}
			})
		}
	}
}

func TestMoveUnmodeledSimulatorStillCleansOwnedKey(t *testing.T) {
	r := newTestRunner(t, "MOVE")
	if err := r.moveStage(); err != nil {
		t.Fatal(err)
	}
	row := r.rows[len(r.rows)-1]
	if row.Outcome != "SKIPPED" || row.Failure != "UNMODELED" {
		t.Fatalf("unexpected MOVE row %+v", row)
	}
	if len(r.owned) != 0 || len(r.pending) != 0 {
		t.Fatal("unmodeled MOVE left owned keys")
	}
}
