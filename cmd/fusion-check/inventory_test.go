package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type inventoryResponseCard struct {
	piv.Card
	respond func(*iso7816.Command, []byte) ([]byte, error)
}

func (c *inventoryResponseCard) DirectAPDUResponses(transport any) bool { return transport == c }

func (c *inventoryResponseCard) Transmit(raw []byte) ([]byte, error) {
	reply, err := c.Card.Transmit(raw)
	if err != nil {
		return reply, err
	}
	cmd, err := iso7816.ParseCommand(raw)
	if err != nil {
		return nil, err
	}
	return c.respond(cmd, reply)
}

func slotRead(cmd *iso7816.Command, tag, selector uint) bool {
	return cmd.Ins == 0xCB && cmd.P1 == 0x3F && cmd.P2 == 0xFF &&
		bytes.Equal(cmd.Data, iso7816.EncodeTLV(selector, iso7816.EncodeTag(tag)))
}

func TestInventoryValidatesReadsBeforePass(t *testing.T) {
	type patchReply func(connection int, cmd *iso7816.Command, reply []byte) ([]byte, error)
	metadataReads := make(map[int]int)
	for _, trial := range []struct {
		name     string
		failure  string
		expected []string
		patch    patchReply
	}{
		{
			name: "good", expected: []string{"Verified 24/24 slots", "SDK metadata | SDK public", "match | match-empty"},
		},
		{
			name:     "direct 6A82 for empty public objects",
			expected: []string{"Verified 24/24 slots", "`FFF327` empty (`6A82`)", "match | match-empty"},
			patch: func(_ int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if cmd.Cla == 0x00 && cmd.Ins == 0xCB && cmd.P1 == 0x3F && !slotRead(cmd, labelTag, 0x5C) {
					return []byte{0x6A, 0x82}, nil
				}
				return reply, nil
			},
		},
		{
			name: "all slot and counter reads rejected", failure: "COUNTER",
			expected: []string{"Verified 0/24 slots", "PIN retries `unverified`", "MGM retries `unverified`",
				"metadata unavailable", "standard object unavailable", "mirror object unavailable", "`6982`"},
			patch: func(_ int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if cmd.Ins == 0xCB && cmd.P1 == 0x3F && !slotRead(cmd, labelTag, 0x5C) {
					return []byte{0x69, 0x82}, nil
				}
				return reply, nil
			},
		},
		{
			name: "malformed public objects", failure: "VERIFICATION",
			expected: []string{"Verified 0/24 slots", "24 had validated metadata", "standard object unclassified",
				"mirror object unclassified", "SDK public unverified"},
			patch: func(_ int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if cmd.Cla == 0x00 && cmd.Ins == 0xCB && !slotRead(cmd, labelTag, 0x5C) {
					return []byte{0x53, 0x03, 0x01, 0x02, 0x03, 0x90, 0x00}, nil
				}
				return reply, nil
			},
		},
		{
			name: "partial public view", failure: "VERIFICATION",
			expected: []string{"Verified 23/24 slots", "mirror object unavailable", "reopen comparison incomplete", "`FFF327` unavailable"},
			patch: func(_ int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if slotRead(cmd, 0xFFF327, 0x5C) {
					return []byte{0x69, 0x82}, nil
				}
				return reply, nil
			},
		},
		{
			name: "changed after reopening", failure: "VERIFICATION",
			expected: []string{"Verified 23/24 slots", "reopened observations changed", "`5FC10E` empty (`9000`)"},
			patch: func(connection int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if connection == 2 && slotRead(cmd, 0x5FC10E, 0x5C) {
					return []byte{0x53, 0x00, 0x90, 0x00}, nil
				}
				return reply, nil
			},
		},
		{
			name: "SDK disagrees with direct metadata", failure: "VERIFICATION",
			expected: []string{"Verified 23/24 slots", "SDK metadata mismatch", "mismatch | match-empty"},
			patch: func(connection int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if slotRead(cmd, 0xFF9011, 0x4D) {
					metadataReads[connection]++
					if metadataReads[connection] == 2 {
						return []byte{0x83, 1, 0x83, 0x8A, 1, 0x05, 0x80, 1, 0x11, 0x9D, 1, 0xAA, 0x90, 0x00}, nil
					}
				}
				return reply, nil
			},
		},
		{
			name: "unknown MGM counters", failure: "COUNTER",
			expected: []string{"Verified 24/24 slots", "PIN retries `5/5`", "MGM retries `unverified`", "Retry counters unverified"},
			patch: func(_ int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if slotRead(cmd, mgmMetaTag, 0x4D) {
					return []byte{0x9A, 0x01, 0x10, 0x90, 0x00}, nil
				}
				return reply, nil
			},
		},
		{
			name: "unrecognized admin", failure: "PROFILE",
			expected: []string{"Verified 0/24 slots", "Admin `unverified`", "Profile unverified", "SDK metadata unobserved"},
			patch: func(_ int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if cmd.Cla == 0x81 && cmd.Ins == 0xCB && cmd.P1 == 0xDF && cmd.P2 == 0x30 {
					return append(iso7816.EncodeTLV(0xDF30, []byte("v4.01")), 0x90, 0x00), nil
				}
				return reply, nil
			},
		},
		{
			name:     "stable low PIN count",
			expected: []string{"Verified 24/24 slots", "PIN retries `3/5`", "Active stages require both counters to be full."},
			patch: func(_ int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if slotRead(cmd, pinMetaTag, 0x4D) {
					return []byte{0x9A, 0x01, 0x05, 0x9B, 0x01, 0x03, 0x90, 0x00}, nil
				}
				return reply, nil
			},
		},
		{
			name: "partial snapshot on transport loss", failure: "TRANSPORT",
			expected: []string{"Verified 0/24 slots", "`5FC10E` empty", "initial mirror object unobserved", "reopened metadata unobserved"},
			patch: func(_ int, cmd *iso7816.Command, reply []byte) ([]byte, error) {
				if slotRead(cmd, 0xFFF327, 0x5C) {
					return nil, errors.New("untrusted transport detail")
				}
				return reply, nil
			},
		},
	} {
		t.Run(trial.name, func(t *testing.T) {
			device, cfg := lifecycleFixture(t)
			connections := 0
			if trial.patch != nil {
				open := cfg.Open
				cfg.Open = func() (piv.Card, error) {
					card, err := open()
					if err != nil {
						return nil, err
					}
					connections++
					connection := connections
					return &inventoryResponseCard{Card: card, respond: func(cmd *iso7816.Command, reply []byte) ([]byte, error) {
						return trial.patch(connection, cmd, reply)
					}}, nil
				}
			}
			r, err := newReport(filepath.Join(t.TempDir(), "report"))
			if err != nil {
				t.Fatal(err)
			}
			rows := (options{stage: "S0"}).selectedPlan()
			failure, retained := runRows(cfg, rows, r)
			status := "COMPLETE"
			if failure != "" {
				status = "STOPPED"
			}
			m := newManifest("S0", status, failure, backendInfo{Name: "sim"}, rows)
			if err := r.finish(m, rows); err != nil {
				t.Fatal(err)
			}
			if failure != trial.failure || m.ActualMGM != 0 || retained {
				t.Fatalf("inventory failure %q, MGM %d, marker retained %t", failure, m.ActualMGM, retained)
			}
			matrix, err := csv.NewReader(bytes.NewReader(readReport(t, r.dir, "matrix.csv"))).ReadAll()
			if err != nil || len(matrix) < 2 || matrix[0][6] != "outcome" || matrix[1][0] != "S0" {
				t.Fatalf("could not read outcome column for S0: %v", err)
			}
			want := pass
			if failure != "" {
				want = fail
			}
			if matrix[1][6] != want {
				t.Fatalf("inventory matrix outcome = %s, want %s", matrix[1][6], want)
			}
			summary := string(readReport(t, r.dir, "summary.md"))
			for _, value := range trial.expected {
				if !strings.Contains(summary, value) {
					t.Errorf("summary omitted %q", value)
				}
			}
			assertReadOnly(t, device, 0)
		})
	}
}
