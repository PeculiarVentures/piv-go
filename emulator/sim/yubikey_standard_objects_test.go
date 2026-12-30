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

func TestYubiKey5StandardObjectAuthorization(t *testing.T) {
	// 5.4.3 was measured on hardware. The 5.7.x expectations are derived.
	public := []uint{
		0x5fc102, 0x5fc107, 0x0101, 0x0100, 0x0102, 0x0500, 0x6010, 0x6011,
		0x3001, 0x6030, 0x9000, 0x5fc104, 0x5fc106, 0x5fc10c, 0x5fc122, 0x5fc123,
	}
	protected := []uint{0x5fc103, 0x5fc108, 0x5fc109, 0x5fc121}
	for _, model := range []string{yubiKey543Model, yubiKey573Model, yubiKey574Model} {
		t.Run(model, func(t *testing.T) {
			certificate := testArtifact(t, "certificate.der")
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "standard-object-auth", sim.Spec{
				Model: model,
				Slots: map[piv.Slot]sim.Slot{piv.SlotSignature: {Certificate: certificate}},
			})
			conn, client := selectedCard(t, device)
			for _, verified := range []bool{false, true} {
				if verified {
					if err := client.VerifyPIN(kit.PIN()); err != nil {
						t.Fatal(err)
					}
				}
				revision := device.Info().Revision
				for _, group := range []struct {
					selectors   []uint
					pinRequired bool
				}{{public, false}, {protected, true}} {
					for _, selector := range group.selectors {
						want := uint16(iso7816.SwFileNotFound)
						if !verified && group.pinRequired {
							want = iso7816.SwSecurityNotSatisfied
						}
						command := iso7816.Command{Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(selector)), Le: 256}
						reply, err := conn.Transmit(command.Bytes())
						if err != nil || !bytes.Equal(reply, []byte{byte(want >> 8), byte(want)}) {
							t.Fatalf("GET DATA %X verified=%t = %X (%v), want %04X", selector, verified, reply, err, want)
						}
						if _, err := client.GetData(selector); !iso7816.IsStatus(err, want) {
							t.Fatalf("SDK GET DATA %X verified=%t = %v, want %04X", selector, verified, err, want)
						}
						got, err := client.ReadCertificate(piv.SlotSignature)
						if err != nil || !bytes.Equal(got, certificate) {
							t.Fatalf("certificate after GET DATA %X verified=%t: %v", selector, verified, err)
						}
					}
				}
				if device.Info().Revision != revision {
					t.Fatal("object reads changed persisted state")
				}
			}
		})
	}
}

func TestYubiKey543EmptyVendorObjectRead(t *testing.T) {
	certificate := testArtifact(t, "certificate.der")
	device, kit := createTestCardFromSpec(t, store.NewMemory(), "vendor-object-read", sim.Spec{
		Model: yubiKey543Model,
		Slots: map[piv.Slot]sim.Slot{piv.SlotSignature: {Certificate: certificate}},
	})
	conn, client := selectedCard(t, device)
	for _, verified := range []bool{false, true} {
		if verified {
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
		}
		for _, tag := range []uint{0x5fff00, 0x5fff02, 0x5fff10} {
			command := iso7816.Command{Ins: 0xcb, P1: 0x3f, P2: 0xff, Data: iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(tag)), Le: 256}
			reply, err := conn.Transmit(command.Bytes())
			if err != nil || !bytes.Equal(reply, []byte{0x6a, 0x82}) {
				t.Fatalf("GET DATA %X verified=%t = %X (%v), want 6A82", tag, verified, reply, err)
			}
			got, err := client.ReadCertificate(piv.SlotSignature)
			if err != nil || !bytes.Equal(got, certificate) {
				t.Fatalf("certificate after reading %X: %v", tag, err)
			}
		}
	}
}
