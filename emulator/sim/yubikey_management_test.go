package sim_test

import (
	"bytes"
	"crypto/des"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKey5ManagementCredentials(t *testing.T) {
	for _, tc := range []struct {
		image     string
		algorithm byte
	}{
		{"yubikey5c-nfc-5-4-3-public@1", piv.Alg3DES},
		{"yubikey5c-nfc-5-7-3-public@1", piv.AlgAES192},
	} {
		t.Run(tc.image, func(t *testing.T) {
			device, factory := createCard(t, store.NewMemory(), tc.image)
			_, client := selectedCard(t, device)
			adapter := yubikey.NewAdapter()
			session := adapters.NewSession(client, adapters.WithManagementCredentials(0, factory.MGM()))
			status, err := adapter.ManagementKeyStatus(session)
			if err != nil || status.Algorithm != tc.algorithm || status.DefaultState != piv.DefaultFactory ||
				status.RetriesLeft != adapters.UnlimitedRetries || status.MaxRetries != adapters.UnlimitedRetries {
				t.Fatalf("factory metadata = %+v, %v", status, err)
			}
			if err := session.AuthenticateManagementKey(adapter); err != nil {
				t.Fatal(err)
			}

			image, err := catalog.Builtin().Image(tc.image)
			if err != nil {
				t.Fatal(err)
			}
			kit, err := sim.NewTestCredentials(image)
			if err != nil {
				t.Fatal(err)
			}
			if len(kit.MGM()) != 24 || bytes.Equal(kit.MGM(), factory.MGM()) {
				t.Fatal("expected a distinct synthetic 24-byte management key")
			}
			repo := store.NewMemory()
			bad := sim.NewCredentials(kit.PIN(), kit.PUK(), make([]byte, 16))
			if _, err := sim.Create(t.Context(), repo, "card", image, bad); !errors.Is(err, sim.ErrInvalidCredentials) {
				t.Fatalf("create with an incorrectly sized management key = %v", err)
			}
			device, err = sim.Create(t.Context(), repo, "card", image, kit)
			if err != nil {
				t.Fatal(err)
			}
			checkDeviceOnCleanup(t, device)
			_, client = selectedCard(t, device)
			session = adapters.NewSession(client, adapters.WithManagementCredentials(0, kit.MGM()))
			status, err = adapter.ManagementKeyStatus(session)
			if err != nil || status.Algorithm != tc.algorithm || status.DefaultState != piv.DefaultChanged {
				t.Fatalf("synthetic credential metadata = %+v, %v", status, err)
			}
			if err := session.AuthenticateManagementKey(adapter); err != nil {
				t.Fatal(err)
			}
			err = client.AuthenticateManagementKeyWithAlgorithm(tc.algorithm, factory.MGM())
			if !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("authenticate with the factory key = %v", err)
			}
			info := device.Info()
			if info.Revision != 1 || info.Counters["mgm"].Kind != sim.CounterUnlimited {
				t.Fatalf("wrong key modified persisted state or retry availability: %+v", info)
			}
			events := device.Events()
			last := events[len(events)-1]
			if last.Class != sim.CommandGAResponse || last.SW != iso7816.SwSecurityNotSatisfied || len(last.CounterChanges) != 0 {
				t.Fatalf("unexpected rejection event: %+v", last)
			}
		})
	}
}

func TestYubiKey5ManagementRotation(t *testing.T) {
	repo := store.NewMemory()
	device, kit := createCard(t, repo, "yubikey5c-nfc-5-4-3-public@1")
	_, client := selectedCard(t, device)
	adapter := yubikey.NewAdapter()
	session := adapters.NewSession(client, adapters.WithManagementCredentials(0, kit.MGM()))
	var currentKey []byte
	for i, tc := range []struct {
		algorithm byte
		size      int
	}{
		{piv.Alg3DES, 24},
		{piv.AlgAES128, 16},
		{piv.AlgAES192, 24},
		{piv.AlgAES256, 32},
	} {
		// Use distinct synthetic DES components when testing 3DES rotation.
		next := make([]byte, tc.size)
		for offset := range next {
			next[offset] = byte(i*32 + offset + 9)
		}
		if err := adapter.ChangeManagementKey(session, tc.algorithm, next); err != nil {
			t.Fatalf("rotate to algorithm %02X: %v", tc.algorithm, err)
		}
		status, err := adapter.ManagementKeyStatus(session)
		if err != nil || status.Algorithm != tc.algorithm || status.DefaultState != piv.DefaultChanged {
			t.Fatalf("rotated metadata = %+v, %v", status, err)
		}
		if session.ManagementAlgorithm != tc.algorithm || !bytes.Equal(session.ManagementKey, next) {
			t.Fatal("adapter session did not adopt the new management credentials")
		}
		if i == 0 {
			err := client.AuthenticateManagementKeyWithAlgorithm(tc.algorithm, kit.MGM())
			if !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
				t.Fatalf("authenticate with retired 3DES key = %v", err)
			}
		}
		currentKey = next
	}
	if got := device.Info().Revision; got != 5 {
		t.Fatalf("revision = %d, want 5", got)
	}
	var writes int
	for _, event := range device.Events() {
		if event.Class == sim.CommandSetManagementKey && event.SW == iso7816.SwSuccess &&
			event.RevisionAfter == event.RevisionBefore+1 && len(event.CounterChanges) == 0 {
			writes++
		}
	}
	if writes != 4 {
		t.Fatalf("management key change events = %d, want 4", writes)
	}
	if err := device.Problems(); err != nil {
		t.Fatal(err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, "card")
	conn, client := selectedCard(t, device)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); !iso7816.IsStatus(err, iso7816.SwIncorrectP1P2) {
		t.Fatalf("authenticate with retired 3DES algorithm = %v", err)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES256, currentKey); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := device.RestoreImage(); err != nil {
		t.Fatal(err)
	}
	_, client = selectedCard(t, device)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatalf("authenticate with restored factory credentials: %v", err)
	}
}

func TestYubiKey5ManagementChallengeOrdering(t *testing.T) {
	device, kit := createCard(t, store.NewMemory(), "yubikey5c-nfc-5-4-3-public@1")
	_, client := selectedCard(t, device)
	nextKey := bytes.Repeat([]byte{0xa7}, 16)
	setKey := &iso7816.Command{Ins: 0xff, P1: 0xff, P2: 0xff, Le: -1,
		Data: append([]byte{piv.AlgAES128}, iso7816.EncodeTLV(0x9b, nextKey)...)}
	challenge := &iso7816.Command{Ins: 0x87, P1: piv.Alg3DES, P2: 0x9b, Le: -1,
		Data: iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x81, nil))}
	answer := &iso7816.Command{Ins: 0x87, P1: piv.Alg3DES, P2: 0x9b, Le: -1,
		Data: iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, make([]byte, des.BlockSize)))}
	checkStatus := func(cmd *iso7816.Command, want uint16) {
		t.Helper()
		response, err := client.Execute(cmd)
		if err != nil || response.StatusWord() != want {
			t.Fatalf("instruction %02X returned %+v, %v, want %04X", cmd.Ins, response, err, want)
		}
	}
	checkStatus(setKey, iso7816.SwSecurityNotSatisfied)
	checkStatus(answer, iso7816.SwConditionsNotMet)

	response, err := client.ExecuteChecked(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Data) != des.BlockSize+4 || !bytes.Equal(response.Data[:4], []byte{0x7c, 0x0a, 0x81, 0x08}) {
		t.Fatal("response did not contain an 8-byte 3DES challenge")
	}
	block, err := des.NewTripleDESCipher(kit.MGM())
	if err != nil {
		t.Fatal(err)
	}
	block.Encrypt(answer.Data[4:], response.Data[4:])
	checkStatus(answer, iso7816.SwSuccess)
	checkStatus(answer, iso7816.SwConditionsNotMet)
	checkStatus(setKey, iso7816.SwSecurityNotSatisfied)

	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	checkStatus(setKey, iso7816.SwSuccess)
	checkStatus(setKey, iso7816.SwSecurityNotSatisfied)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, nextKey); err != nil {
		t.Fatal(err)
	}
	if err := device.Problems(); err != nil {
		t.Fatal(err)
	}
}
