package sim_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestQualifiedYubiKeyPINStatus(t *testing.T) {
	for _, model := range []string{neoModel, yubiKey4Model} {
		t.Run(model, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), model, "qualified-pin-status")
			client, rt, conn := selectTestCard(t, device)
			assertStatus := func(wantSW uint16, wantRetries int, blocked bool) {
				t.Helper()
				revision := device.Info().Revision
				assertAPDUStatus(t, conn, &iso7816.Command{Ins: 0x20, P2: 0x80, Le: -1}, wantSW)
				status, err := admin.ReadPINStatus(rt, piv.PINTypeCard)
				if err != nil || status.Verified || status.Blocked != blocked || status.RetriesLeft != wantRetries {
					t.Fatalf("passive PIN status = %+v, %v", status, err)
				}
				if device.Info().Revision != revision {
					t.Fatal("passive status changed the snapshot")
				}
			}
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			assertStatus(0x63c3, 3, false)
			if err := admin.ChangePIN(rt, kit.PIN(), nextTestPIN); err != nil {
				t.Fatal(err)
			}
			assertStatus(0x63c3, 3, false)

			const replacementPUK = "49763215"
			if err := admin.ChangePUK(rt, kit.PUK(), replacementPUK); err != nil {
				t.Fatal(err)
			}
			for i, sw := range []uint16{0x63c2, 0x63c1, 0x6983} {
				reported := []int{2, 1, -1}[i]
				err := client.VerifyPIN(wrongTestPIN)
				requireYubiKeyRejection(t, err, piv.CredentialPIN, piv.CredentialStepVerify, sw, reported, i == 2)
			}
			assertStatus(0x6983, 0, true)
			if err := admin.UnblockPIN(rt, replacementPUK, kit.PIN()); err != nil {
				t.Fatal(err)
			}
			assertStatus(0x63c3, 3, false)
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestQualifiedYubiKeyPublicAPDUs(t *testing.T) {
	type frame struct {
		size int
		sw   uint16
	}
	for _, tc := range []struct {
		model      string
		otpVersion []byte
		normal     []frame
		short      []frame
	}{
		{neoModel, []byte{3, 4, 1}, []frame{{253, 0x61f8}, {248, 0x9000}}, []frame{{253, 0x61f8}, {248, 0x9000}}},
		{yubiKey4Model, []byte{4, 2, 8}, []frame{{254, 0x61f7}, {247, 0x9000}}, []frame{{16, 0x61ff}, {255, 0x61e6}, {230, 0x9000}}},
	} {
		t.Run(tc.model, func(t *testing.T) {
			cert := testArtifact(t, "certificate.der")
			spec := sim.Spec{Model: tc.model, Slots: map[piv.Slot]sim.Slot{piv.SlotSignature: {Certificate: cert}}}
			device, _ := createTestCardFromSpec(t, store.NewMemory(), "qualified-wire", spec)
			_, rt, conn := selectTestCard(t, device)
			transmit := func(cmd []byte, wantSW uint16) []byte {
				t.Helper()
				reply, err := conn.Transmit(cmd)
				if err != nil || len(reply) < 2 {
					t.Fatalf("transmit %X: %X, %v", cmd, reply, err)
				}
				if got := binary.BigEndian.Uint16(reply[len(reply)-2:]); got != wantSW {
					t.Fatalf("transmit %X: status %04X, want %04X", cmd, got, wantSW)
				}
				return reply[:len(reply)-2]
			}
			selectPIV := []byte{0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0}
			selectOTP := []byte{0, 0xa4, 4, 0, 7, 0xa0, 0, 0, 5, 0x27, 0x20, 1, 0}
			fci := []byte{0x61, 0x11, 0x4f, 6, 0, 0, 0x10, 0, 1, 0, 0x79, 7, 0x4f, 5, 0xa0, 0, 0, 3, 8}
			if got := transmit(selectPIV, 0x9000); !bytes.Equal(got, fci) {
				t.Fatalf("PIV SELECT response = %X, want %X", got, fci)
			}
			transmit([]byte{0, 0xf7, 0, 0x96}, 0x6d00)
			transmit([]byte{0, 0xf8, 0, 0, 0}, 0x6d00)
			if got := transmit(selectOTP, 0x9000); len(got) != 10 || !bytes.HasPrefix(got, tc.otpVersion) {
				t.Fatalf("OTP SELECT response = %X, want ten bytes with OTP version prefix %X", got, tc.otpVersion)
			}

			trace := recordYubiKeyAPDUs(rt, conn)
			identity, err := adapters.ReadTokenIdentity(rt)
			if err != nil || identity.SerialError != nil || len(identity.SerialNumber) != 4 ||
				binary.BigEndian.Uint32(identity.SerialNumber) != device.Info().Serial {
				t.Fatalf("OTP fallback identity = %+v, %v", identity, err)
			}
			trace.check(t, selectPIV, []byte{0, 0xf8, 0, 0}, selectOTP, []byte{0, 1, 0x10, 0}, selectPIV)

			for _, read := range []struct {
				le     byte
				frames []frame
			}{{0, tc.normal}, {16, tc.short}} {
				cmd := []byte{0, 0xcb, 0x3f, 0xff, 5, 0x5c, 3, 0x5f, 0xc1, 0x0a, read.le}
				var object []byte
				for _, want := range read.frames {
					got := transmit(cmd, want.sw)
					if len(got) != want.size {
						t.Fatalf("Le=%d: response to %X is %d bytes, want %d", read.le, cmd, len(got), want.size)
					}
					object = append(object, got...)
					cmd = []byte{0, 0xc0, 0, 0, byte(want.sw)}
				}
				der, err := piv.ParseCertificateObjectDER(object)
				if err != nil || !bytes.Equal(der, cert) {
					t.Fatalf("Le=%d: reassembled certificate differs from the fixture: %v", read.le, err)
				}
			}
		})
	}
}
