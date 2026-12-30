package sim_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestQualifiedYubiKeyECDH(t *testing.T) {
	for _, test := range []struct {
		model     string
		algorithm byte
		slot      piv.Slot
		curve     ecdh.Curve
		generate  bool
	}{
		{neoModel, piv.AlgECCP256, piv.SlotAuthentication, ecdh.P256(), false},
		{yubiKey4Model, piv.AlgECCP256, piv.SlotAuthentication, ecdh.P256(), false},
		{yubiKey4Model, piv.AlgECCP384, piv.SlotKeyManagement, ecdh.P384(), false},
		{yubiKey543Model, piv.AlgECCP256, piv.SlotAuthentication, ecdh.P256(), true},
		{yubiKey543Model, piv.AlgECCP384, piv.SlotKeyManagement, ecdh.P384(), true},
	} {
		t.Run(test.model+"/"+test.slot.String(), func(t *testing.T) {
			spec := sim.Spec{Model: test.model}
			if !test.generate {
				spec.Slots = map[piv.Slot]sim.Slot{test.slot: {Key: test.algorithm, SyntheticCertificate: true}}
			}
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "agreement", spec)
			client, rt, conn := selectTestCard(t, device)
			public := agreementTestPublicKey(t, rt, kit, test.slot, test.algorithm, test.generate)
			peer, err := test.curve.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			cardPublic, err := public.ECDH()
			if err != nil {
				t.Fatal(err)
			}
			want, err := peer.ECDH(cardPublic)
			if err != nil {
				t.Fatal(err)
			}
			point := peer.PublicKey().Bytes()
			cmd := privateOperationAPDU(test.algorithm, test.slot, true, 0x85, point)
			assertAPDUStatus(t, conn, cmd, 0x6982)
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			revision := device.Info().Revision
			if got := privateOperationOutput(t, conn, cmd); !bytes.Equal(got, want) {
				t.Fatal("card ECDH secret differs from the host secret")
			}
			offCurve := make([]byte, len(point))
			offCurve[0] = 0x04
			for _, invalid := range [][]byte{nil, point[:len(point)-1], offCurve} {
				assertAPDUStatus(t, conn, privateOperationAPDU(test.algorithm, test.slot, true, 0x85, invalid), 0x6a80)
			}
			withoutPlaceholder := privateOperationAPDU(test.algorithm, test.slot, false, 0x85, point)
			if test.model == yubiKey543Model {
				if got := privateOperationOutput(t, conn, withoutPlaceholder); !bytes.Equal(got, want) {
					t.Fatal("ECDH without a response placeholder differs from the host secret")
				}
			} else {
				assertAPDUStatus(t, conn, withoutPlaceholder, 0x6a80)
			}
			if device.Info().Revision != revision {
				t.Fatal("ECDH changed the persisted card state")
			}
		})
	}
}

func TestQualifiedYubiKeyECDHUsesPrivateKeyPolicies(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), yubiKey543Model, "agreement-policies")
	client, rt, conn := selectTestCard(t, device)
	adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
	adapter := rt.Adapter.(*yubikey.Adapter)
	const slot = piv.SlotSignature
	const algorithm = piv.AlgECCP256
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cmd := privateOperationAPDU(algorithm, slot, true, 0x85, peer.PublicKey().Bytes())
	if _, err := adapter.GenerateKey(rt.Session, slot, algorithm, piv.PinPolicyAlways, piv.TouchPolicyNever); err != nil {
		t.Fatal(err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	assertAPDUStatus(t, conn, cmd, 0x9000)
	assertAPDUStatus(t, conn, cmd, 0x6982)
	if _, err := adapter.GenerateKey(rt.Session, slot, algorithm, piv.PinPolicyNever, piv.TouchPolicyAlways); err != nil {
		t.Fatal(err)
	}
	assertAPDUStatus(t, conn, cmd, 0x6982)
	if err := device.Touch(); err != nil {
		t.Fatal(err)
	}
	assertAPDUStatus(t, conn, cmd, 0x9000)
	assertAPDUStatus(t, conn, cmd, 0x6982)
}

func TestQualifiedYubiKeyP256NegativeSigningAPDUs(t *testing.T) {
	for _, test := range []struct {
		model    string
		generate bool
		neo      bool
	}{
		{neoModel, false, true},
		{yubiKey4Model, false, false},
		{yubiKey543Model, true, false},
	} {
		t.Run(test.model, func(t *testing.T) {
			const slot = piv.SlotAuthentication
			const algorithm = piv.AlgECCP256
			spec := sim.Spec{Model: test.model}
			if !test.generate {
				spec.Slots = map[piv.Slot]sim.Slot{slot: {Key: algorithm, SyntheticCertificate: true}}
			}
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "ecdsa-negatives", spec)
			client, rt, conn := selectTestCard(t, device)
			public := agreementTestPublicKey(t, rt, kit, slot, algorithm, test.generate)
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte("synthetic P-256 authentication challenge"))
			emptyTemplate := &iso7816.Command{Ins: 0x87, P1: algorithm, P2: byte(slot), Le: 256, Data: []byte{0x7c, 0}}
			assertAPDUStatus(t, conn, emptyTemplate, 0x6a80)
			for _, input := range []struct {
				name        string
				placeholder bool
				digest      []byte
				accept      bool
			}{
				{"missing response placeholder", false, digest[:], true},
				{"empty digest", true, nil, true},
				{"33-byte digest", true, append(digest[:], 1), test.neo},
				{"34-byte digest", true, append(digest[:], 1, 2), false},
			} {
				t.Run(input.name, func(t *testing.T) {
					cmd := privateOperationAPDU(algorithm, slot, input.placeholder, 0x81, input.digest)
					if !input.accept {
						assertAPDUStatus(t, conn, cmd, 0x6a80)
						return
					}
					verifyDigest := input.digest
					if len(verifyDigest) == 0 {
						// The emulator signs the empty APDU challenge as a zero digest.
						verifyDigest = []byte{0}
					}
					if signature := privateOperationOutput(t, conn, cmd); !ecdsa.VerifyASN1(public, verifyDigest, signature) {
						t.Fatal("ECDSA signature did not verify")
					}
				})
			}
		})
	}
}

func agreementTestPublicKey(t *testing.T, rt *adapters.Runtime, kit *sim.Credentials, slot piv.Slot, algorithm byte, generate bool) *ecdsa.PublicKey {
	t.Helper()
	adapter := rt.Adapter.(*yubikey.Adapter)
	if generate {
		adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
		public, err := adapter.GenerateKey(rt.Session, slot, algorithm, piv.PinPolicyOnce, piv.TouchPolicyNever)
		if err != nil {
			t.Fatal(err)
		}
		return public.(*ecdsa.PublicKey)
	}
	der, err := adapter.ReadCertificate(rt.Session, slot)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate.PublicKey.(*ecdsa.PublicKey)
}

func privateOperationAPDU(algorithm byte, slot piv.Slot, responsePlaceholder bool, tag uint, input []byte) *iso7816.Command {
	var fields []byte
	if responsePlaceholder {
		fields = iso7816.EncodeTLV(0x82, nil)
	}
	fields = append(fields, iso7816.EncodeTLV(tag, input)...)
	return &iso7816.Command{
		Ins: 0x87, P1: algorithm, P2: byte(slot), Le: 256, Data: iso7816.EncodeTLV(0x7c, fields),
	}
}

func privateOperationOutput(t *testing.T, conn *sim.Conn, cmd *iso7816.Command) []byte {
	t.Helper()
	raw, err := conn.Transmit(cmd.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	response, err := iso7816.ParseResponse(raw)
	if err != nil || response.StatusWord() != 0x9000 {
		t.Fatalf("private operation response = %X, %v", raw, err)
	}
	template, rest, err := iso7816.ParseTLV(response.Data)
	if err != nil || len(rest) != 0 || template.Tag != 0x7c {
		t.Fatalf("invalid dynamic authentication template: %X, %v", response.Data, err)
	}
	output, rest, err := iso7816.ParseTLV(template.Value)
	if err != nil || len(rest) != 0 || output.Tag != 0x82 {
		t.Fatalf("invalid response field: %X, %v", template.Value, err)
	}
	return output.Value
}
