package yubikey

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestPreflightManagementKeyChangeInfersYubiKeyAlgorithm(t *testing.T) {
	for _, tc := range []struct {
		name        string
		keySize     int
		metadata    byte
		version     []byte
		wantErr     bool
		wantCommand []byte
	}{
		{name: "invalid length", keySize: 17, wantErr: true},
		{name: "legacy 3DES", keySize: 24, wantCommand: []byte{0xA4, yubiKeyInsGetMetadata}},
		{name: "ambiguous AES-192", keySize: 24, metadata: piv.AlgAES192, version: []byte{5, 4, 2},
			wantCommand: []byte{0xA4, yubiKeyInsGetMetadata, yubiKeyInsGetVersion}},
		{name: "legacy rejects AES", keySize: 16, version: []byte{5, 4, 1}, wantErr: true,
			wantCommand: []byte{0xA4, yubiKeyInsGetVersion}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.SetSuccessResponse(0xA4, nil)
			if tc.metadata == 0 {
				card.SetResponse(yubiKeyInsGetMetadata, nil, iso7816.SwInsNotSupported)
			} else {
				card.SetSuccessResponse(yubiKeyInsGetMetadata, encodeManagementMetadataTLV(tc.metadata, false, 0x01))
			}
			card.SetSuccessResponse(yubiKeyInsGetVersion, tc.version)
			session := newYubiKeyPolicySession(card)
			session.ManagementAlgorithm = 0
			runtime := adapters.NewRuntime(session, NewAdapter())

			err := admin.PreflightManagementKeyChange(context.Background(), runtime, 0, make([]byte, tc.keySize), false)
			if (err != nil) != tc.wantErr || tc.version != nil && tc.wantErr && !errors.Is(err, ErrAESManagementKeyRequiresNewerFirmware) {
				t.Fatalf("preflight returned %v, want error: %t", err, tc.wantErr)
			}
			var commands []byte
			for _, command := range card.TransmittedCommands {
				commands = append(commands, command[1])
			}
			if !bytes.Equal(commands, tc.wantCommand) {
				t.Fatalf("preflight sent %X, want %X", commands, tc.wantCommand)
			}
			if session.ManagementAlgorithm != 0 || !bytes.Equal(session.ManagementKey, defaultManagementKey) {
				t.Fatal("preflight changed the current management credentials")
			}
		})
	}
}

func TestChangeManagementKeyPreflight(t *testing.T) {
	for _, tc := range []struct {
		name      string
		algorithm byte
		size      int
		version   []byte
	}{
		{name: "unknown", algorithm: piv.AlgECCP256, size: 16},
		{name: "wrong AES-128 length", algorithm: piv.AlgAES128, size: 24},
		{name: "malformed inferred length", size: 17},
		{name: "AES-128 on legacy", algorithm: piv.AlgAES128, size: 16, version: []byte{4, 3, 7}},
		{name: "AES-192 on 5.4.1", algorithm: piv.AlgAES192, size: 24, version: []byte{5, 4, 1}},
		{name: "inferred AES-256 on NEO", size: 32, version: []byte{1, 0, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			session := newYubiKeyPolicySession(card)
			if tc.version != nil {
				card.SetSuccessResponse(yubiKeyInsGetVersion, tc.version)
			}
			err := NewAdapter().ChangeManagementKeyWithTouch(session, tc.algorithm, make([]byte, tc.size), true)
			wantCommands := 0
			if tc.version != nil {
				wantCommands++
				if !errors.Is(err, adapters.ErrManagementKeyChangeUnsupported) {
					t.Fatalf("rotation err = %v, want unsupported", err)
				}
			}
			if err == nil || len(card.TransmittedCommands) != wantCommands {
				t.Fatalf("rotation returned %v after %d APDUs, want %d", err, len(card.TransmittedCommands), wantCommands)
			}
		})
	}
}

func TestChangeManagementKeyInfersAmbiguousKeyAndAcceptsSupportedAES(t *testing.T) {
	for _, version := range [][]byte{{5, 4, 2}, {0, 0, 1}} {
		card := emulator.NewCard()
		card.SetSuccessResponse(yubiKeyInsGetVersion, version)
		card.SetSuccessResponse(yubiKeyInsGetMetadata, encodeManagementMetadataTLV(piv.AlgAES192, false, 0x01))
		card.SetSuccessResponse(yubiKeyInsSetManagementKey, nil)
		enqueueManagementAuth(card)
		challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, make([]byte, 16)))
		card.EnqueueResponse(0x87, challenge, iso7816.SwSuccess)
		card.EnqueueResponse(0x87, nil, iso7816.SwSuccess)
		session := newYubiKeyPolicySession(card)
		key := bytes.Repeat([]byte{0x22}, 24)
		runtime := adapters.NewRuntime(session, NewAdapter())
		if err := admin.ChangeManagementKey(runtime, 0, key); err != nil {
			t.Fatalf("inferred rotation at version %v failed: %v", version, err)
		}
		commands := card.TransmittedCommands
		if len(commands) != 7 || commands[0][1] != yubiKeyInsGetMetadata || commands[1][1] != yubiKeyInsGetVersion ||
			commands[4][1] != yubiKeyInsSetManagementKey || session.ManagementAlgorithm != piv.AlgAES192 || !bytes.Equal(session.ManagementKey, key) {
			t.Fatalf("unexpected inferred rotation at version %v", version)
		}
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
		commands int
	}{
		{name: "clean rejection", writeSW: iso7816.SwWrongData, want: iso7816.StatusError(iso7816.SwWrongData), commands: 4},
		{name: "state-change warning", writeSW: 0x6300, want: iso7816.StatusError(0x6300), stage: "write", commands: 4},
		{name: "lost response", writeErr: lostResponse, want: lostResponse, stage: "write", commands: 4},
		{name: "verification rejected", writeSW: iso7816.SwSuccess, verifySW: iso7816.SwSecurityNotSatisfied,
			want: iso7816.StatusError(iso7816.SwSecurityNotSatisfied), stage: "verification", commands: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			card.RegisterINSHandler(yubiKeyInsSetManagementKey, func(_ *emulator.Card, _ []byte) ([]byte, error) {
				return emulator.BuildResponse(nil, tc.writeSW), tc.writeErr
			})
			enqueueManagementAuth(card)
			card.EnqueueResponse(0x87, nil, tc.verifySW)
			session := newYubiKeyPolicySession(card)
			session.ManagementAlgorithm = 0
			card.SetResponse(yubiKeyInsGetMetadata, nil, iso7816.SwInsNotSupported)

			err := NewAdapter().ChangeManagementKey(session, piv.Alg3DES, bytes.Repeat([]byte{0x22}, 24))
			var mutation *adapters.ManagementKeyMutationError
			if !errors.Is(err, tc.want) || errors.As(err, &mutation) != (tc.stage != "") ||
				mutation != nil && (mutation.Stage != tc.stage || mutation.Verified) {
				t.Fatalf("rotation error = %v, want %v at stage %q", err, tc.want, tc.stage)
			}
			if len(card.TransmittedCommands) != tc.commands ||
				session.ManagementAlgorithm != 0 || !bytes.Equal(session.ManagementKey, defaultManagementKey) {
				t.Fatal("rotation retried or updated the session credentials after a failed write or verification")
			}
		})
	}
}
