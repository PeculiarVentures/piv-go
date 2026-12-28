package sim_test

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestQualifiedNEOSelectKeepsPINOnce(t *testing.T) {
	const slot = piv.SlotKeyManagement
	spec := sim.Spec{Model: neoModel, Slots: map[piv.Slot]sim.Slot{
		slot:              {Key: piv.AlgRSA1024, SyntheticCertificate: true},
		piv.SlotSignature: {Key: piv.AlgRSA2048, SyntheticCertificate: true},
	}}
	device, kit := createTestCardFromSpec(t, store.NewMemory(), "neo-select", spec)
	client, _, conn := selectTestCard(t, device)
	public := rsaCertificateKey(t, client, slot)
	alwaysPublic := rsaCertificateKey(t, client, piv.SlotSignature)
	digest := sha256.Sum256([]byte("NEO reselection test"))
	opts := piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256}
	sign := func(client *piv.Client) ([]byte, error) {
		return client.SignRSA(piv.AlgRSA1024, slot, public, digest[:], opts)
	}
	signAlways := func() ([]byte, error) {
		return client.SignRSA(piv.AlgRSA2048, piv.SlotSignature, alwaysPublic, digest[:], opts)
	}
	assertDenied := func(client *piv.Client) {
		t.Helper()
		if _, err := sign(client); !iso7816.IsStatus(err, 0x6982) {
			t.Fatalf("signature with unverified PIN: %v", err)
		}
	}
	assertDenied(client)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	if _, err := signAlways(); err != nil {
		t.Fatalf("PIN Always signing after VERIFY: %v", err)
	}
	otp := &iso7816.Command{Ins: 0xa4, P1: 0x04, Data: []byte{0xa0, 0, 0, 0x05, 0x27, 0x20, 0x01}, Le: 256}
	for _, selectOTP := range []bool{false, true} {
		if err := client.VerifyPIN(kit.PIN()); err != nil {
			t.Fatal(err)
		}
		if selectOTP {
			assertAPDUStatus(t, conn, otp, 0x9000)
		}
		if err := client.Select(); err != nil {
			t.Fatal(err)
		}
		if _, err := signAlways(); !iso7816.IsStatus(err, 0x6982) {
			t.Fatalf("PIN Always remained fresh after SELECT (OTP=%t): %v", selectOTP, err)
		}
		sig, err := sign(client)
		if err != nil || rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], sig) != nil {
			t.Fatalf("PIN Once lost after SELECT (OTP=%t): %v", selectOTP, err)
		}
	}
	if err := device.Reinsert(); err != nil {
		t.Fatal(err)
	}
	fresh, _, _ := selectTestCard(t, device)
	assertDenied(fresh)
}

func rsaCertificateKey(t *testing.T, client *piv.Client, slot piv.Slot) *rsa.PublicKey {
	t.Helper()
	der, err := client.ReadCertificate(slot)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	key, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected RSA certificate, got %T", cert.PublicKey)
	}
	return key
}

func TestQualifiedRSA2048ResponseFragments(t *testing.T) {
	for _, tc := range []struct {
		model  string
		traces [][]rsaResponseFragment
	}{
		{yubiKey4Model, [][]rsaResponseFragment{
			{{255, 0x6109}, {9, 0x9000}},
			{{5, 0x61ff}, {255, 0x6104}, {4, 0x9000}},
			{{16, 0x61f8}, {248, 0x9000}},
			{{160, 0x6168}, {104, 0x9000}},
			{{105, 0x619f}, {159, 0x9000}},
			{{95, 0x61a9}, {169, 0x9000}},
		}},
		{yubiKey543Model, [][]rsaResponseFragment{
			{{255, 0x6109}, {9, 0x9000}},
			{{3, 0x6100}, {256, 0x6105}, {5, 0x9000}},
			{{49, 0x61d7}, {215, 0x9000}},
			{{241, 0x6117}, {23, 0x9000}},
			{{45, 0x61db}, {219, 0x9000}},
			{{164, 0x6164}, {100, 0x9000}},
		}},
	} {
		t.Run(tc.model, func(t *testing.T) {
			const slot = piv.SlotSignature
			spec := sim.Spec{Model: tc.model}
			if tc.model == yubiKey4Model {
				spec.Slots = map[piv.Slot]sim.Slot{slot: {Key: piv.AlgRSA2048, SyntheticCertificate: true}}
			}
			device, kit := createTestCardFromSpec(t, store.NewMemory(), "rsa-fragments", spec)
			client, rt, conn := selectTestCard(t, device)
			var public *rsa.PublicKey
			if tc.model == yubiKey4Model {
				public = rsaCertificateKey(t, client, slot)
			} else {
				adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
				key, err := rt.Adapter.(*yubikey.Adapter).GenerateKey(rt.Session, slot, piv.AlgRSA2048, piv.PinPolicyAlways, piv.TouchPolicyNever)
				if err != nil {
					t.Fatal(err)
				}
				public = key.(*rsa.PublicKey)
			}
			recorder := &rsaFragmentRecorder{Conn: conn}
			client = piv.NewClient(recorder)
			digest := sha256.Sum256([]byte("RSA continuation qualification"))
			if _, err := client.SignRSA(piv.AlgRSA2048, slot, public, digest[:], piv.RSAPKCS1v15DigestOptions{Hash: crypto.SHA256}); !iso7816.IsStatus(err, 0x6982) {
				t.Fatalf("signature with unverified PIN: %v", err)
			}
			opts := piv.RSAPSSOptions{Hash: crypto.SHA256, MGF1Hash: crypto.SHA256, SaltLength: sha256.Size}
			// Check every observed shape for the model, then the start of the next cycle.
			for i := range len(tc.traces) + 1 {
				want := tc.traces[i%len(tc.traces)]
				recorder.fragments = nil
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
				sig, err := client.SignRSA(piv.AlgRSA2048, slot, public, digest[:], opts)
				if err != nil || rsa.VerifyPSS(public, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: sha256.Size}) != nil {
					t.Fatalf("fragmented signature invalid: %v", err)
				}
				if !slices.Equal(want, recorder.fragments) {
					t.Fatalf("fragments = %v, want %v", recorder.fragments, want)
				}
			}
		})
	}
}

type rsaResponseFragment struct {
	length int
	status uint16
}

type rsaFragmentRecorder struct {
	*sim.Conn
	fragments []rsaResponseFragment
}

func (card *rsaFragmentRecorder) Transmit(raw []byte) ([]byte, error) {
	reply, err := card.Conn.Transmit(raw)
	if err == nil && raw[0] == 0x00 && (raw[1] == 0x87 || raw[1] == 0xc0) {
		r, parseErr := iso7816.ParseResponse(reply)
		if parseErr != nil {
			return nil, parseErr
		}
		card.fragments = append(card.fragments, rsaResponseFragment{len(r.Data), r.StatusWord()})
	}
	return reply, err
}
