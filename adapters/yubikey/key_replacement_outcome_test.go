package yubikey

import (
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestLogicalKeyDeletionOutcomeAfterUnsupportedMove(t *testing.T) {
	const slot = piv.SlotSignature
	endFailure := errors.New("test End failed")
	for _, tc := range []struct {
		name          string
		moveStatus    uint16
		generateSW    uint16
		ignoreMarker  bool
		opaque        string
		replaced      bool
		wantStage     string
		wantOutcome   piv.Outcome
		wantMutations []byte
	}{
		{"direct unsupported instruction", iso7816.SwInsNotSupported, 0, false, "", true, "end", piv.Applied, []byte{0xF6, 0x47, 0xDB, 0xDB}},
		{"direct unsupported class", iso7816.SwClaNotSupported, 0, false, "", true, "end", piv.Applied, []byte{0xF6, 0x47, 0xDB, 0xDB}},
		{"opaque transport", iso7816.SwInsNotSupported, 0, false, "transport", true, "end", piv.Unknown, []byte{0xF6, 0x47, 0xDB, 0xDB}},
		{"opaque marker readback", iso7816.SwInsNotSupported, 0, false, "marker read", true, "end", piv.Unknown, []byte{0xF6, 0x47, 0xDB, 0xDB}},
		{"continued unsupported status", 0x6101, 0, false, "", false, "delete command", piv.Unknown, []byte{0xF6}},
		{"ambiguous MOVE status", iso7816.SwUnknown, 0, false, "", false, "delete command", piv.Unknown, []byte{0xF6}},
		{"replacement generation fails", iso7816.SwInsNotSupported, iso7816.SwWrongData, false, "", false, "generate replacement key", piv.Unknown, []byte{0xF6, 0x47}},
		{"replacement marker readback fails", iso7816.SwClaNotSupported, 0, true, "", false, "verify replacement marker", piv.Unknown, []byte{0xF6, 0x47, 0xDB}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der := mustCreateYubiKeyTestCertificate(t)
			cert := iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, der))
			card := newReplacementTestCard(t, slot, cert, nil)
			card.SetResponse(yubiKeyInsMoveKey, nil, tc.moveStatus)
			card.SetResponse(0xC0, nil, iso7816.SwInsNotSupported)
			card.generateStatus = tc.generateSW
			markerTag, _ := PublicKeyObjectID(slot)
			card.ignoreWrite[markerTag] = tc.ignoreMarker

			adapter, session := NewAdapter(), newYubiKeyPolicySession(card.Card)
			plan := planReplacement(t, adapter, session, slot)
			card.TransmittedCommands = nil
			enqueueManagementAuth(card.Card)
			direct := true
			transport := &outcomeTestCard{Card: card.Card, endErr: endFailure, direct: func() bool { return direct }, transmitBefore: func(raw []byte) error {
				markerRead := raw[1] == 0xCB && card.generations > 0 && len(card.writes) == 1
				direct = tc.opaque != "transport" && !(tc.opaque == "marker read" && markerRead)
				return nil
			}}
			session.Client = piv.NewClient(transport)
			result, err := adapter.ApplyPlannedKeyDeletion(session, slot, plan)
			requireYubiKeyOutcome(t, err, piv.OperationDeleteKey, tc.wantStage, tc.wantOutcome)

			var end *piv.TransactionEndError
			if !errors.As(err, &end) || end.CallbackSucceeded != tc.replaced || !errors.Is(err, endFailure) {
				t.Fatalf("End evidence = %v, want completed fallback %t", err, tc.replaced)
			}
			if tc.replaced {
				standardTag, _ := piv.ObjectIDForSlot(slot)
				if result.Outcome != adapters.KeyDeletionLogical ||
					parseReplacementMarker(slot, card.objects[markerTag]).kind != replacementVerified ||
					!slices.Equal(card.objects[standardTag], []byte{0x53, 0x00}) {
					t.Fatalf("logical deletion result = %+v", result)
				}
			}
			var mutations []byte
			for _, cmd := range card.TransmittedCommands {
				switch cmd[1] {
				case yubiKeyInsMoveKey, 0x47, 0xDB:
					mutations = append(mutations, cmd[1])
				}
			}
			if !slices.Equal(mutations, tc.wantMutations) {
				t.Fatalf("mutations = %X, want %X", mutations, tc.wantMutations)
			}
		})
	}
}

func TestYubiKeyGenerateRequiresAttestedMarkerReadback(t *testing.T) {
	const slot = piv.SlotSignature
	endFailure := errors.New("test End failed")
	for _, tc := range []struct {
		name      string
		continued bool
		opaque    bool
		rewrite   bool
		wantStage string
		outcome   piv.Outcome
	}{
		{name: "direct missing marker", wantStage: "end", outcome: piv.Applied},
		{name: "opaque missing marker", opaque: true, wantStage: "end", outcome: piv.Unknown},
		{name: "GET RESPONSE reports missing marker", continued: true, wantStage: "persist public key", outcome: piv.Unknown},
		{name: "direct rewritten marker", rewrite: true, wantStage: "end", outcome: piv.Applied},
		{name: "opaque rewritten marker", opaque: true, rewrite: true, wantStage: "end", outcome: piv.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := (replacementMarker{kind: replacementAcknowledged}).encode(slot)
			card := newReplacementTestCard(t, slot, nil, marker)
			card.ignoreWrite[signatureStandaloneTag] = !tc.rewrite && (tc.continued || tc.opaque)
			if tc.rewrite {
				card.metadataStatus = iso7816.SwInsNotSupported
			}
			card.beforeWrite = func(tag uint, _ []byte) (uint16, error) {
				if tag == signatureStandaloneTag && !tc.rewrite {
					if tc.continued {
						card.readError[tag] = 0x6101
					} else {
						card.readError[tag] = iso7816.SwFileNotFound
					}
				}
				return 0, nil
			}
			card.SetResponse(0xC0, nil, iso7816.SwFileNotFound)
			enqueueManagementAuth(card.Card)
			session := newYubiKeyPolicySession(card.Card)
			direct := true
			session.Client = piv.NewClient(&outcomeTestCard{Card: card.Card, endErr: endFailure, direct: func() bool { return direct }, transmitBefore: func(raw []byte) error {
				direct = !tc.opaque || card.generations == 0 || (raw[1] != 0xDB && raw[1] != 0xCB)
				return nil
			}})

			key, err := NewAdapter().GenerateKey(session, slot, piv.AlgECCP256, 0, 0)
			requireYubiKeyOutcome(t, err, piv.OperationGenerateKey, tc.wantStage, tc.outcome)
			var end *piv.TransactionEndError
			if key == nil || !errors.As(err, &end) || end.CallbackSucceeded == tc.continued || !errors.Is(err, endFailure) {
				t.Fatalf("outcome = %v, key available = %t, want completed callback %t", err, key != nil, !tc.continued)
			}
			var partial *adapters.SlotMutationError
			if tc.continued && (!errors.As(err, &partial) || partial.Stage != "persist public key" ||
				!errors.Is(err, iso7816.StatusError(iso7816.SwFileNotFound)) ||
				!slices.Equal(card.objects[signatureStandaloneTag], marker)) {
				t.Fatalf("lost the failed marker read or the old marker: %v", err)
			}
			if tc.opaque && !tc.rewrite && !slices.Equal(card.objects[signatureStandaloneTag], marker) {
				t.Fatal("opaque absence fixture did not retain the old marker")
			}
			count := 0
			for _, cmd := range card.TransmittedCommands {
				if cmd[1] == 0xC0 {
					count++
				}
			}
			if (count == 1) != tc.continued {
				t.Fatalf("GET RESPONSE count = %d, want continuation %t", count, tc.continued)
			}
		})
	}
}
