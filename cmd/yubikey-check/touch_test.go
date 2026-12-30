package main

import (
	"strings"
	"testing"
)

func TestTouchStageCoversSigningAndAgreementPolicies(t *testing.T) {
	for _, firmware := range []string{"5.7.3", "5.7.4"} {
		t.Run(firmware, func(t *testing.T) {
			r := testFirmware(t, "S5", firmware)
			if err := r.touchStage(); err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, row := range r.rows {
				if strings.HasPrefix(row.Operation, "touch-") {
					count++
				}
				if row.Outcome != "PASS" {
					t.Fatalf("case %s outcome %s (%s)", row.ID, row.Outcome, row.Failure)
				}
			}
			if count != 12 {
				t.Fatalf("tested %d touch cases, want 12", count)
			}
			observations := cryptoObservations(t, r)
			for step, count := range map[string]int{"touch-timeout": 12, "touch-after-success-without-new-verify": 6, "touch-always-next-operation": 6, "cached-after-16-seconds": 6, "cached-after-card-reset": 6} {
				cryptoRequireStatus(t, observations, step, count, "6982")
			}
			for step, count := range map[string]int{"touch-after-timeout-without-new-verify": 12, "cached-same-slot": 6, "cached-after-select": 6, "cached-after-reconnect": 6, "cached-other-slot": 1} {
				cryptoRequireStatus(t, observations, step, count, "9000")
			}
			if len(r.owned) != 0 || len(r.pending) != 0 {
				t.Fatal("test key remained after touch qualification")
			}
		})
	}
}
