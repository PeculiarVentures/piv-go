package yubikey

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyManagementRejectionRequiresDirectChallengeAnswer(t *testing.T) {
	challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, yubiKeyTestChallenge))
	for _, tc := range []struct {
		name         string
		challenge    []byte
		requestSW    uint16
		answerSW     uint16
		continuation uint16
		algorithm    byte
		keyLength    int
		directClient bool
		noAdapter    bool
		wantSW       uint16
		wantTyped    bool
		wantText     string
	}{
		{name: "success", challenge: challenge, requestSW: 0x9000, answerSW: 0x9000},
		{name: "request rejected", requestSW: 0x6982, wantSW: 0x6982,
			wantText: "iso7816: status 6982: security status not satisfied"},
		{name: "direct answer rejected", challenge: challenge, requestSW: 0x9000, answerSW: 0x6982, wantSW: 0x6982,
			wantTyped: true, wantText: "iso7816: status 6982: security status not satisfied"},
		{name: "GET RESPONSE rejected", challenge: challenge, requestSW: 0x9000, answerSW: 0x6103, continuation: 0x6982,
			wantSW: 0x6982, wantText: "iso7816: status 6982: security status not satisfied"},
		{name: "generic warning", challenge: challenge, requestSW: 0x9000, answerSW: 0x6300, wantSW: 0x6300,
			wantText: "iso7816: status 6300: unknown status"},
		{name: "authentication blocked status", challenge: challenge, requestSW: 0x9000, answerSW: 0x6983, wantSW: 0x6983,
			wantText: "iso7816: status 6983: authentication method blocked"},
		{name: "malformed challenge", challenge: []byte{0x7C}, requestSW: 0x9000,
			wantText: "parse challenge response: iso7816: TLV missing length"},
		{name: "invalid challenge length", challenge: []byte{0x7C, 0x03, 0x81, 0x01, 0x00}, requestSW: 0x9000,
			wantText: "challenge length 1 does not match block size 8"},
		{name: "unsupported algorithm", algorithm: 0xFE, wantText: "unsupported management algorithm 0xFE"},
		{name: "invalid key length", keyLength: 16, wantText: "3DES management key must be 24 bytes, got 16"},
		{name: "direct client answer rejected", challenge: challenge, requestSW: 0x9000, answerSW: 0x6982, wantSW: 0x6982,
			directClient: true, wantText: "iso7816: status 6982: security status not satisfied"},
		{name: "session without adapter", challenge: challenge, requestSW: 0x9000, answerSW: 0x6982, wantSW: 0x6982,
			noAdapter: true, wantText: "iso7816: status 6982: security status not satisfied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			session := newYubiKeyPolicySession(card)
			if tc.algorithm != 0 {
				session.ManagementAlgorithm = tc.algorithm
			}
			if tc.keyLength != 0 {
				session.ManagementKey = make([]byte, tc.keyLength)
			}
			var headers [][]byte
			authHeader := []byte{0x00, 0x87, piv.Alg3DES, 0x9B}
			if tc.requestSW != 0 {
				card.EnqueueResponse(0x87, tc.challenge, tc.requestSW)
				headers = append(headers, authHeader)
			}
			if tc.answerSW != 0 {
				card.EnqueueResponse(0x87, nil, tc.answerSW)
				headers = append(headers, authHeader)
			}
			if tc.continuation != 0 {
				card.SetResponse(0xC0, nil, tc.continuation)
				headers = append(headers, []byte{0x00, 0xC0, 0x00, 0x00})
			}
			var err error
			switch {
			case tc.directClient:
				err = session.Client.AuthenticateManagementKey(session.ManagementKey)
			case tc.noAdapter:
				err = session.AuthenticateManagementKey(nil)
			default:
				err = adapters.NewRuntime(session, NewAdapter()).AuthenticateManagementKey()
			}
			requireManagementRejectionAPDUs(t, card, headers...)
			if tc.wantText == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			want := "piv: management authenticate: " + tc.wantText
			if err == nil || err.Error() != want {
				t.Fatalf("error = %v, want %q", err, want)
			}
			if tc.wantSW != 0 {
				requireManagementRejectionStatus(t, err, tc.wantSW)
			}
			var rejection *piv.CredentialRejectedError
			if errors.As(err, &rejection) != tc.wantTyped {
				t.Fatalf("error = %v, want typed rejection: %t", err, tc.wantTyped)
			}
			if rejection != nil {
				requireManagementRejectionStep(t, err, piv.CredentialStepVerify)
			}
		})
	}
}

func TestYubiKeyRotationClassifiesManagementKeyRoles(t *testing.T) {
	for _, tc := range []struct {
		name      string
		currentSW uint16
		newSW     uint16
		step      piv.CredentialStep
		wantText  string
	}{
		{name: "current key rejected", currentSW: 0x6982, step: piv.CredentialStepCurrentManagementKey,
			wantText: "authenticate current management key: piv: management authenticate: iso7816: status 6982: security status not satisfied"},
		{name: "new key rejected", currentSW: 0x9000, newSW: 0x6982, step: piv.CredentialStepNewManagementKey,
			wantText: "management key may have changed (verification failed): piv: management authenticate: iso7816: status 6982: security status not satisfied"},
		{name: "success", currentSW: 0x9000, newSW: 0x9000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := emulator.NewCard()
			challenge := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, yubiKeyTestChallenge))
			card.EnqueueResponse(0x87, challenge, 0x9000)
			card.EnqueueResponse(0x87, nil, tc.currentSW)
			auth := []byte{0x00, 0x87, piv.Alg3DES, 0x9B}
			headers := [][]byte{auth, auth}
			if tc.newSW != 0 {
				card.SetSuccessResponse(yubiKeyInsSetManagementKey, nil)
				card.EnqueueResponse(0x87, challenge, 0x9000)
				card.EnqueueResponse(0x87, nil, tc.newSW)
				headers = append(headers, []byte{0x00, 0xFF, 0xFF, 0xFF}, auth, auth)
			}
			session := newYubiKeyPolicySession(card)
			newKey := bytes.Repeat([]byte{0xAA}, 24)
			err := NewAdapter().ChangeManagementKey(session, piv.Alg3DES, newKey)
			requireManagementRejectionAPDUs(t, card, headers...)
			if tc.wantText == "" {
				if err != nil || !bytes.Equal(session.ManagementKey, newKey) {
					t.Fatalf("verified rotation error = %v, want session to publish new key", err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantText || !bytes.Equal(session.ManagementKey, defaultManagementKey) {
				t.Fatalf("failed rotation error = %v, want %q with old session key", err, tc.wantText)
			}
			requireManagementRejectionStep(t, err, tc.step)
			requireManagementRejectionStatus(t, err, 0x6982)
			if tc.step == piv.CredentialStepNewManagementKey {
				requireYubiKeyOutcome(t, err, piv.OperationChangeManagementKey, "verification", piv.Unknown)
			} else {
				requireYubiKeyOutcome(t, err, piv.OperationChangeManagementKey, "authenticate current management key", piv.NotSent)
			}
			var mutation *adapters.ManagementKeyMutationError
			if errors.As(err, &mutation) != (tc.step == piv.CredentialStepNewManagementKey) {
				t.Fatalf("unexpected management mutation error: %v", err)
			}
			if mutation != nil && (mutation.Stage != "verification" || mutation.Verified) {
				t.Fatalf("mutation stage = %q, verified = %v", mutation.Stage, mutation.Verified)
			}
		})
	}
}

func requireManagementRejectionAPDUs(t *testing.T, card *emulator.Card, headers ...[]byte) {
	t.Helper()
	if len(card.TransmittedCommands) != len(headers) {
		t.Fatalf("sent %d APDUs, want %d", len(card.TransmittedCommands), len(headers))
	}
	for i, header := range headers {
		if !bytes.HasPrefix(card.TransmittedCommands[i], header) {
			t.Errorf("command %d does not have the expected header %X", i, header)
		}
	}
}

func requireManagementRejectionStatus(t *testing.T, err error, want uint16) {
	t.Helper()
	var status interface{ StatusWord() uint16 }
	if !errors.Is(err, iso7816.StatusError(want)) || !errors.As(err, &status) || status.StatusWord() != want {
		t.Fatalf("error = %v, want original status %04X", err, want)
	}
}

func requireManagementRejectionStep(t *testing.T, err error, want piv.CredentialStep) {
	t.Helper()
	var rejection *piv.CredentialRejectedError
	if !errors.As(err, &rejection) || rejection.Kind != piv.CredentialManagementKey ||
		rejection.Step != want || rejection.RetriesLeft != -1 || rejection.Blocked {
		t.Fatalf("error = %v, want management key rejection at step %v", err, want)
	}
	var nested *piv.CredentialRejectedError
	if errors.As(rejection.Unwrap(), &nested) {
		t.Fatal("error chain contains a second credential rejection")
	}
}
