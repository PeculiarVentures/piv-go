package sim_test

import (
	"bytes"
	"encoding/hex"
	"strconv"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestLegacyYubiKeyStandardObjectAbsence(t *testing.T) {
	selectors := []string{
		"5FC107", "0101", "0100", "0102", "0500", "6010", "6011", "3001", "6030", "9000",
		"5FC103", "5FC104", "5FC106", "5FC108", "5FC109", "5FC10C", "5FC121", "5FC122", "5FC123",
	}
	for _, model := range []string{neoModel, yubiKey4Model} {
		t.Run(model, func(t *testing.T) {
			certificate := testArtifact(t, "certificate.der")
			device, _ := createTestCardFromSpec(t, store.NewMemory(), "standard-objects", sim.Spec{
				Model: model,
				Slots: map[piv.Slot]sim.Slot{piv.SlotSignature: {Certificate: certificate}},
			})
			conn, client := selectedCard(t, device)
			revision := device.Info().Revision
			for _, selector := range selectors {
				encoded, err := hex.DecodeString(selector)
				if err != nil {
					t.Fatal(err)
				}
				command := iso7816.Command{Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x5c, encoded), Le: 256}
				reply, err := conn.Transmit(command.Bytes())
				if err != nil || !bytes.Equal(reply, []byte{0x6a, 0x82}) {
					t.Fatalf("GET DATA %s = %X (%v), want 6A82", selector, reply, err)
				}
				tag, err := strconv.ParseUint(selector, 16, 32)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := client.GetData(uint(tag)); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
					t.Fatalf("SDK GET DATA %s = %v, want 6A82", selector, err)
				}
			}
			got, err := client.ReadCertificate(piv.SlotSignature)
			if err != nil || !bytes.Equal(got, certificate) {
				t.Fatalf("certificate after absent reads = %X (%v)", got, err)
			}
			if device.Info().Revision != revision {
				t.Fatal("object reads changed persisted state")
			}
		})
	}
}
