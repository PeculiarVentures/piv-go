package main

import (
	"strconv"
	"strings"

	"github.com/PeculiarVentures/piv-go/piv"
)

type algorithm struct {
	code byte
	name string
}

var (
	p256    = algorithm{piv.AlgECCP256, "p256"}
	p384    = algorithm{piv.AlgECCP384, "p384"}
	rsa1024 = algorithm{piv.AlgRSA1024, "rsa1024"}
	rsa2048 = algorithm{piv.AlgRSA2048, "rsa2048"}
	rsa3072 = algorithm{piv.AlgRSA3072, "rsa3072"}
	primary = []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth}
)

func qualificationPlan() []testCase {
	cases := []testCase{
		{Stage: "S0"},
		caseFor("S1", piv.SlotKeyManagement, p256),
		{Stage: "S2", Slot: 0x83, Alg: rsa3072.code, Algorithm: rsa3072.name, Certificates: true},
		{Stage: "S3", Slot: piv.SlotSignature, Alg: p256.code, Algorithm: p256.name, Generate: true, ResetSlot: true},
	}
	for _, alg := range []algorithm{p384, rsa2048, rsa3072} {
		cases = append(cases, caseFor("S4", piv.SlotKeyManagement, alg))
	}
	expanded := []piv.Slot{0x9A, 0x9C, 0x9E, 0x82, 0x84, 0x95}
	for _, slot := range expanded {
		cases = append(cases, caseFor("S5", slot, p256))
	}
	examined := make(map[[2]byte]bool)
	for _, tc := range cases {
		if tc.Slot != 0 && !tc.Generate {
			examined[[2]byte{byte(tc.Slot), tc.Alg}] = true
		}
	}
	for _, slot := range fusionSlots {
		for _, alg := range []algorithm{p256, p384, rsa2048, rsa3072} {
			if !examined[[2]byte{byte(slot), alg.code}] {
				cases = append(cases, caseFor("S6", slot, alg))
			}
		}
	}
	for _, slot := range primary {
		for _, alg := range []algorithm{p256, p384, rsa1024, rsa2048} {
			if slot != piv.SlotSignature || alg != p256 {
				tc := caseFor("S7", slot, alg)
				tc.Generate = true
				cases = append(cases, tc)
			}
		}
	}
	return cases
}

func caseFor(stage string, slot piv.Slot, alg algorithm) testCase {
	return testCase{Stage: stage, Slot: slot, Alg: alg.code, Algorithm: alg.name}
}

func (tc testCase) id() string {
	if tc.Slot == 0 {
		return tc.Stage
	}
	return tc.Stage + "-" + tc.Slot.String() + "-" + tc.Algorithm
}

func (tc testCase) operation() string {
	switch {
	case tc.Slot == 0:
		return "inventory"
	case tc.Generate:
		return "generate"
	default:
		return "import"
	}
}

func (tc testCase) slotName() string {
	if tc.Slot == 0 {
		return ""
	}
	return tc.Slot.String()
}

func (tc testCase) plannedMGM() int {
	switch {
	case tc.Slot == 0:
		return 0
	case tc.Certificates:
		return 5
	default:
		return 2
	}
}

func parseSlots(value string) (map[piv.Slot]bool, bool) {
	slots := make(map[piv.Slot]bool)
	for _, item := range strings.Split(value, ",") {
		name := strings.TrimSpace(item)
		ref, err := strconv.ParseUint(name, 16, 8)
		slot := piv.Slot(ref)
		if err != nil || len(name) != 2 || slots[slot] {
			return nil, false
		}
		if _, err := piv.ObjectIDForSlot(slot); err != nil {
			return nil, false
		}
		slots[slot] = true
	}
	return slots, true
}
