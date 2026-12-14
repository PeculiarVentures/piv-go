package safenet

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestChangeManagementKeyRejectsInvalidInputsWithoutAPDU(t *testing.T) {
	for _, tc := range []struct {
		name      string
		algorithm byte
		size      int
	}{
		{"implicit", 0, 16},
		{"unknown", piv.AlgECCP256, 16},
		{"AES-128 wrong length", piv.AlgAES128, 24},
		{"AES-192", piv.AlgAES192, 24},
		{"AES-256", piv.AlgAES256, 32},
		{"3DES", piv.Alg3DES, 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			session := adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(piv.AlgAES128, defaultManagementKey))
			err := NewAdapter().ChangeManagementKey(session, tc.algorithm, make([]byte, tc.size))
			if err == nil || len(card.TransmittedCommands) != 0 {
				t.Fatalf("invalid new key returned %v after %d APDUs", err, len(card.TransmittedCommands))
			}
		})
	}
}

func TestChangeManagementKeyReportsWriteOutcome(t *testing.T) {
	lostResponse := errors.New("test connection lost during write")
	for _, tc := range []struct {
		name     string
		writeSW  uint16
		writeErr error
		verifySW uint16
		want     error
		stage    string
		authAPDU int
	}{
		{name: "alternate current algorithm", writeSW: iso7816.SwSuccess, verifySW: iso7816.SwSuccess, authAPDU: 4},
		{name: "clean rejection", writeSW: iso7816.SwWrongData, want: iso7816.StatusError(iso7816.SwWrongData), authAPDU: 2},
		{name: "state-change warning", writeSW: 0x6300, want: iso7816.StatusError(0x6300), stage: "write", authAPDU: 2},
		{name: "state-change error", writeSW: 0x6501, want: iso7816.StatusError(0x6501), stage: "write", authAPDU: 2},
		{name: "lost response", writeErr: lostResponse, want: lostResponse, stage: "write", authAPDU: 2},
		{name: "verification rejected", writeSW: iso7816.SwSuccess, verifySW: iso7816.SwSecurityNotSatisfied,
			want: iso7816.StatusError(iso7816.SwSecurityNotSatisfied), stage: "verification", authAPDU: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			card.SetSuccessResponse(0xCB, nil)
			card.RegisterINSHandler(0xDB, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, tc.writeSW), tc.writeErr
			})
			oldKey := bytes.Repeat([]byte{0x11}, 24)
			newKey := bytes.Repeat([]byte{0x22}, 16)
			desChallenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, make([]byte, 8)))
			aesChallenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, make([]byte, 16)))
			card.EnqueueResponse(0x87, desChallenge, iso7816.SwSuccess)
			card.EnqueueResponse(0x87, nil, iso7816.SwSuccess)
			card.EnqueueResponse(0x87, aesChallenge, iso7816.SwSuccess)
			card.EnqueueResponse(0x87, nil, tc.verifySW)
			oldAlgorithm := byte(piv.Alg3DES)
			if tc.stage != "" {
				oldAlgorithm = 0
			}
			session := adapters.NewSession(piv.NewClient(card), adapters.WithManagementCredentials(oldAlgorithm, oldKey))

			err := NewAdapter().ChangeManagementKey(session, piv.AlgAES128, newKey)
			if tc.want != nil {
				stage := tc.stage
				if stage == "" {
					stage = "write"
				}
				requireSafeNetOutcome(t, err, "change-management-key", stage, piv.Unknown)
			}
			var mutation *adapters.ManagementKeyMutationError
			if !errors.Is(err, tc.want) || errors.As(err, &mutation) != (tc.stage != "") ||
				mutation != nil && (mutation.Stage != tc.stage || mutation.Verified) {
				t.Fatalf("rotation error = %v, want %v at stage %q", err, tc.want, tc.stage)
			}
			if tc.stage == "verification" {
				var rejection *piv.CredentialRejectedError
				var status interface{ StatusWord() uint16 }
				if errors.As(err, &rejection) || !errors.As(err, &status) || status.StatusWord() != tc.verifySW {
					t.Fatalf("SafeNet verification error = %v, want unclassified status %04X", err, tc.verifySW)
				}
			}
			var auth, writes int
			for _, command := range card.TransmittedCommands {
				switch command[1] {
				case 0x87:
					auth++
				case 0xDB:
					writes++
				}
			}
			if auth != tc.authAPDU || writes != 1 {
				t.Fatalf("sent %d authentication APDUs and %d writes, want %d and 1", auth, writes, tc.authAPDU)
			}
			wantKey, wantAlgorithm := oldKey, oldAlgorithm
			if err == nil {
				wantKey, wantAlgorithm = newKey, piv.AlgAES128
			}
			if session.ManagementAlgorithm != wantAlgorithm || !bytes.Equal(session.ManagementKey, wantKey) {
				t.Fatal("session changed credentials before successful verification")
			}
		})
	}
}
