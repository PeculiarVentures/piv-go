package safenet

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestNewDeleteKeyEmulatorCardSupportsDeleteKeyFlow(t *testing.T) {
	session := &adapters.Session{
		Client:        piv.NewClient(NewDeleteKeyEmulatorCard()),
		ReaderName:    "SafeNet eToken Fusion",
		ManagementKey: append([]byte(nil), defaultManagementKey...),
	}

	if err := NewAdapter().DeleteKey(session, piv.SlotAuthentication); err != nil {
		t.Fatalf("DeleteKey() error = %v", err)
	}
}

func TestNewGenerateKeyEmulatorCardSupportsVendorGenerateKeyFlow(t *testing.T) {
	client := piv.NewClient(NewGenerateKeyEmulatorCard(piv.SlotAuthentication))
	session := &adapters.Session{
		Client:        client,
		ReaderName:    "SafeNet eToken Fusion",
		ManagementKey: append([]byte(nil), defaultManagementKey...),
	}

	adapter := NewAdapter()
	if err := session.WithTransaction(func(session *adapters.Session) error {
		if err := adapter.PrepareGenerateKey(session, piv.SlotAuthentication, piv.AlgECCP256); err != nil {
			return err
		}
		publicKey, err := session.Client.GenerateKeyPair(piv.SlotAuthentication, piv.AlgECCP256)
		if err != nil {
			return err
		}
		return adapter.FinalizeGenerateKey(session, piv.SlotAuthentication, piv.AlgECCP256, publicKey)
	}); err != nil {
		t.Fatalf("transactional SafeNet generation hooks: %v", err)
	}
}

func TestSafeNetKeyDeletionInvalidatesPublicCopiesBeforePrivateKey(t *testing.T) {
	const slot = piv.SlotAuthentication
	standard, _ := piv.ObjectIDForSlot(slot)
	mirror, _ := mirrorObjectTag(slot)
	generation, _ := generationObjectTag(slot)
	wantOrder := []uint{standard, mirror, generation, generation}
	wantData := [][]byte{{0x53, 0}, {0x53, 0}, {0x7F, 0x48, 0}, {0x7F, 0x49, 0}}
	denied := iso7816.StatusError(iso7816.SwSecurityNotSatisfied)
	lost := errors.New("lost SafeNet response")
	for _, tc := range []struct {
		name       string
		failAt     int
		cause      error
		stage      string
		keyChanged bool
	}{
		{name: "success", failAt: -1},
		{"first write rejected", 0, denied, "", false},
		{"first response lost", 0, lost, "clear standard slot object", false},
		{"mirror rejected after standard changed", 1, denied, "clear mirror public object", false},
		{"private write rejected", 2, denied, "clear private key", false},
		{"private response lost", 2, lost, "clear private key", true},
		{"public generation clear rejected", 3, denied, "clear generation public object", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := NewDeleteKeyEmulatorCard()
			certificate := buildCertificateObject(mustCreateSafeNetTestCertificate(t))
			card.RegisterHandler(isGetDataCommand, (&safeNetScenarioEmulator{objects: map[uint][]byte{
				standard: certificate,
				mirror:   certificate,
			}}).handleGetData)
			var writes []uint
			card.RegisterINSHandler(0xDB, func(card *emulator.Card, raw []byte) ([]byte, error) {
				if !card.InTransaction {
					t.Fatal("SafeNet delete used an unscoped write")
				}
				cmd, err := iso7816.ParseCommand(raw)
				if err != nil {
					return nil, err
				}
				selector, payload, err := iso7816.ParseTLV(cmd.Data)
				index := len(writes)
				if err != nil || selector.Tag != 0x5C || index >= len(wantData) || !bytes.Equal(payload, wantData[index]) {
					t.Fatalf("unexpected delete write %X, error %v", raw, err)
				}
				var tag uint
				for _, b := range selector.Value {
					tag = tag<<8 | uint(b)
				}
				writes = append(writes, tag)
				if index == tc.failAt {
					if tc.cause == denied {
						return emulator.BuildResponse(nil, iso7816.SwSecurityNotSatisfied), nil
					}
					return nil, tc.cause
				}
				return emulator.BuildSuccessResponse(nil), nil
			})
			session := adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			err := NewAdapter().DeleteKey(session, slot)
			want := wantOrder
			if tc.failAt >= 0 {
				want = want[:tc.failAt+1]
			}
			if !errors.Is(err, tc.cause) || !slices.Equal(writes, want) {
				t.Fatalf("delete = %v, writes %X; want %v, writes %X", err, writes, tc.cause, want)
			}
			if tc.failAt >= 0 {
				stage := tc.stage
				if stage == "" {
					stage = "clear standard slot object"
				}
				requireSafeNetOutcome(t, err, "delete-key", stage, piv.Unknown)
			}
			var partial *adapters.SlotMutationError
			if errors.As(err, &partial) != (tc.stage != "") || partial != nil && (partial.Stage != tc.stage || partial.PrivateKeyMayHaveChanged != tc.keyChanged) {
				t.Fatalf("incorrect partial stage: %v", err)
			}
		})
	}
}
