package sim_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyRSA2048ChainPINAlways(t *testing.T) {
	const slot = piv.SlotSignature
	// RSA maps the representative one to one, preserving the modulus width.
	representative := make([]byte, 256)
	representative[255] = 1
	data := iso7816.EncodeTLV(0x7c, append([]byte{0x82, 0x00}, iso7816.EncodeTLV(0x81, representative)...))
	const split = 216
	first := &iso7816.Command{Cla: 0x10, Ins: 0x87, P1: piv.AlgRSA2048, P2: byte(slot), Data: data[:split], Le: -1}
	final := &iso7816.Command{Ins: 0x87, P1: piv.AlgRSA2048, P2: byte(slot), Data: data[split:], Le: 256}
	prepareChain := func(t *testing.T) (*sim.Device, *sim.Conn, *piv.Client) {
		t.Helper()
		device, kit := createCard(t, store.NewMemory(), yubiKey543SigningImage)
		conn, client := selectedCard(t, device)
		if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
			t.Fatal(err)
		}
		if _, err := client.GenerateKeyPairWithPolicies(slot, piv.AlgRSA2048, piv.PinPolicyAlways, piv.TouchPolicyNever); err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyPIN(kit.PIN()); err != nil {
			t.Fatal(err)
		}
		return device, conn, client
	}

	t.Run("retry rejected continuation", func(t *testing.T) {
		device, conn, client := prepareChain(t)
		assertAPDUStatus(t, conn, first, 0x9000)
		if err := device.InjectFault(sim.Fault{Class: sim.CommandSign, Point: sim.FaultRejectBefore, Occurrence: 1}); err != nil {
			t.Fatal(err)
		}
		if response, err := conn.Transmit(final.Bytes()); response != nil || !errors.Is(err, iso7816.ErrNotTransmitted) {
			t.Fatalf("rejected final frame returned %X, %v", response, err)
		}
		response, err := client.ExecuteChecked(final)
		if err != nil {
			t.Fatalf("retry final frame without a new VERIFY: %v", err)
		}
		want := iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, representative))
		if !bytes.Equal(response.Data, want) {
			t.Fatal("retried chain did not return the expected RSA signature")
		}
	})
	t.Run("status on final frame consumes fresh PIN", func(t *testing.T) {
		device, conn, client := prepareChain(t)
		if err := device.InjectFault(sim.Fault{Class: sim.CommandSign, Point: sim.FaultReplyStatus, Occurrence: 1, SW: 0x6581}); err != nil {
			t.Fatal(err)
		}
		assertAPDUStatus(t, conn, first, 0x9000)
		if reply, err := conn.Transmit(final.Bytes()); err != nil || !bytes.Equal(reply, []byte{0x65, 0x81}) {
			t.Fatalf("faulted final frame returned %X, %v", reply, err)
		}
		if _, err := client.Authenticate(piv.AlgRSA2048, slot, representative); !iso7816.IsStatus(err, 0x6982) {
			t.Fatalf("new chain after a faulted signature without a new VERIFY: %v", err)
		}
		if err := device.Problems(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("metadata abandons chain", func(t *testing.T) {
		_, conn, client := prepareChain(t)
		assertAPDUStatus(t, conn, first, 0x9000)
		assertAPDUStatus(t, conn, &iso7816.Command{Ins: 0xf7, P2: byte(piv.PINTypeCard), Le: -1}, 0x9000)
		if _, err := client.Authenticate(piv.AlgRSA2048, slot, representative); !iso7816.IsStatus(err, 0x6982) {
			t.Fatalf("new chain after metadata without a new VERIFY: %v", err)
		}
	})
	t.Run("different slot cannot continue chain", func(t *testing.T) {
		_, conn, _ := prepareChain(t)
		assertAPDUStatus(t, conn, first, 0x9000)
		wrongSlot := *final
		wrongSlot.P2 = byte(piv.SlotKeyManagement)
		if response, err := conn.Transmit(wrongSlot.Bytes()); response != nil || !errors.Is(err, sim.ErrUnmodeled) {
			t.Fatalf("mismatched final frame returned %X, %v", response, err)
		}
	})
}
