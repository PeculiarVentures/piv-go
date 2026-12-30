package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCryptoStageCoversBothSlotKindsAndOrigins(t *testing.T) {
	for _, firmware := range []string{"5.7.3", "5.7.4"} {
		t.Run(firmware, func(t *testing.T) {
			r := testFirmware(t, "S2", firmware)
			if err := r.cryptoStage(); err != nil {
				t.Fatal(err)
			}
			counts := make(map[string]int)
			for _, row := range r.rows {
				if strings.HasPrefix(row.Operation, "crypto-") {
					counts["matrix"]++
				}
				if strings.HasPrefix(row.Operation, "agreement-always-") {
					counts["always"]++
				}
				if row.Operation == "agreement-empty-slot" {
					counts["empty"]++
				}
				if row.Outcome != "PASS" {
					t.Fatalf("case %s outcome %s (%s)", row.ID, row.Outcome, row.Failure)
				}
			}
			if counts["matrix"] != 32 || counts["always"] != 12 || counts["empty"] != 1 {
				t.Fatalf("incomplete matrix %v", counts)
			}
			observations := cryptoObservations(t, r)
			for step, count := range map[string]int{"agreement-verified-canonical": 12, "agreement-verified-without-82": 8, "agreement-verified-82-after-85": 8, "pin-always-immediate": 12} {
				cryptoRequireStatus(t, observations, step, count, "9000")
			}
			cryptoRequireStatus(t, observations, "agreement-before-pin", 12, "6982")
			cryptoRequireStatus(t, observations, "pin-always-after-metadata", 12, "6982")
			cryptoRequireStatus(t, observations, "x25519-short-before-pin", 4, "6A80")
			cryptoRequireStatus(t, observations, "x25519-short-after-pin", 4, "6A80")
			if len(r.owned) != 0 || len(r.pending) != 0 {
				t.Fatal("test key remained after qualification")
			}
		})
	}
}

func cryptoObservations(t *testing.T, r *runner) map[string][]map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(r.opt.out, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	result := make(map[string][]map[string]any)
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte{10}) {
		var event struct {
			Type string `json:"type"`
			Data struct {
				Step        string         `json:"step"`
				Observation map[string]any `json:"observation"`
			} `json:"data"`
		}
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if event.Type == "observation" && event.Data.Observation != nil {
			result[event.Data.Step] = append(result[event.Data.Step], event.Data.Observation)
		}
	}
	return result
}
func cryptoRequireStatus(t *testing.T, observations map[string][]map[string]any, step string, count int, status string) {
	t.Helper()
	if len(observations[step]) != count {
		t.Fatalf("%s occurred %d times, want %d", step, len(observations[step]), count)
	}
	for _, data := range observations[step] {
		if data["status"] != status {
			t.Fatalf("%s status %v, want %s", step, data["status"], status)
		}
		if status == "9000" && data["verified"] != true {
			t.Fatalf("%s successful crypto was not verified", step)
		}
	}
}
