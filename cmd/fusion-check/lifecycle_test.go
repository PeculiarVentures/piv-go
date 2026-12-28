package main

import (
	"bytes"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/piv"
)

func lifecycleFixture(t *testing.T) (*sim.Device, runConfig) {
	t.Helper()
	device, credentials, err := newSimulatorDevice(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Error("closing simulator failed")
		}
	})
	return device, runConfig{
		Open: func() (piv.Card, error) { return device.Connect() }, Reader: device.Info().ReaderName,
		Cred: credentials, Emit: func(string, any) error { return nil },
	}
}

func assertReadOnly(t *testing.T, device *sim.Device, from int) {
	t.Helper()
	for _, event := range device.Events()[from:] {
		switch event.Class {
		case sim.CommandGAChallenge, sim.CommandGAResponse, sim.CommandVerify, sim.CommandGenerateKey, sim.CommandPutData:
			t.Errorf("preflight sent %s", event.Class)
		}
	}
}

func TestLifecycleRejectsSwapBeforeMutation(t *testing.T) {
	first, cfg := lifecycleFixture(t)
	second, _ := lifecycleFixture(t)
	opens := 0
	cfg.Open = func() (piv.Card, error) {
		opens++
		if opens == 1 {
			return first.Connect()
		}
		return second.Connect()
	}
	tc := testCase{Stage: "S1", Slot: piv.SlotKeyManagement, Alg: piv.AlgECCP256}
	result, err := runCase(cfg, tc)
	if err == nil || result.Failure != "IDENTITY" || result.MGM != 0 || result.Remaining != "NONE" || opens != 2 {
		t.Fatalf("swap result %+v with %d connections", result, opens)
	}
	assertReadOnly(t, first, 0)
	assertReadOnly(t, second, 0)
}

func TestLifecycleRequiresFullRetryCounters(t *testing.T) {
	for _, secret := range []string{"PIN", "MGM"} {
		t.Run(secret, func(t *testing.T) {
			device, cfg := lifecycleFixture(t)
			conn, err := device.Connect()
			if err != nil {
				t.Fatal(err)
			}
			client := piv.NewClient(conn)
			if err := client.Select(); err != nil {
				t.Fatal("selecting test applet failed")
			}
			switch secret {
			case "PIN":
				err = client.VerifyPIN("!" + cfg.Cred.PIN[1:])
			case "MGM":
				wrong := bytes.Clone(cfg.Cred.MGM)
				wrong[0] ^= 0x80
				err = client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, wrong)
			}
			if err == nil {
				t.Fatal("simulator accepted deliberately incorrect test credential")
			}
			if err := conn.Close(); err != nil {
				t.Fatal("closing test connection failed")
			}
			from := len(device.Events())
			result, err := runCase(cfg, testCase{Stage: "S1", Slot: piv.SlotKeyManagement, Alg: piv.AlgECCP256})
			if err == nil || result.Failure != "COUNTER" || result.MGM != 0 || result.Remaining != "NONE" {
				t.Fatalf("low counter result %+v", result)
			}
			assertReadOnly(t, device, from)
		})
	}
}

func TestLifecycleSkipsOccupiedGenerationSlot(t *testing.T) {
	device, cfg := lifecycleFixture(t)
	conn, err := device.Connect()
	if err != nil {
		t.Fatal(err)
	}
	private, err := newSyntheticKey(piv.AlgECCP256)
	if err != nil {
		t.Fatal(err)
	}
	session := adapters.NewSession(piv.NewClient(conn), adapters.WithReaderName(cfg.Reader),
		adapters.WithManagementCredentials(piv.AlgAES128, cfg.Cred.MGM))
	if err := safenet.NewAdapter().ImportKey(session, piv.SlotSignature, piv.AlgECCP256, private, piv.PinPolicyDefault, piv.TouchPolicyDefault); err != nil {
		t.Fatal("preparing occupied simulator slot failed")
	}
	if err := conn.Close(); err != nil {
		t.Fatal("closing test connection failed")
	}
	from := len(device.Events())
	tc := testCase{Stage: "S3", Slot: piv.SlotSignature, Alg: piv.AlgECCP256, Generate: true, ResetSlot: true}
	result, err := runCase(cfg, tc)
	if err != nil || result.Create != skipped || result.MGM != 0 || result.Remaining != "NONE" {
		t.Fatalf("occupied target result %+v", result)
	}
	assertReadOnly(t, device, from)
}

type labelOverrideCard struct {
	piv.Card
	reply []byte
}

func (c *labelOverrideCard) DirectAPDUResponses(transport any) bool { return transport == c }

func (c *labelOverrideCard) Transmit(cmd []byte) ([]byte, error) {
	reply, err := c.Card.Transmit(cmd)
	if err == nil && bytes.Equal(cmd, []byte{0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xFF, 0x12, 0x05}) {
		return bytes.Clone(c.reply), nil
	}
	return reply, err
}

func TestLifecycleRequiresQualifiedLabelForCertificateChecks(t *testing.T) {
	for _, trial := range []struct {
		name  string
		reply []byte
	}{
		{"missing", []byte{0x6A, 0x82}},
		{"unknown", append([]byte("unverified Token Fusion NFC PIV label"), 0x90, 0x00)},
	} {
		t.Run(trial.name, func(t *testing.T) {
			device, cfg := lifecycleFixture(t)
			cfg.Open = func() (piv.Card, error) {
				conn, err := device.Connect()
				if err != nil {
					return nil, err
				}
				return &labelOverrideCard{Card: conn, reply: trial.reply}, nil
			}
			tc := testCase{Stage: "S2", Slot: 0x83, Alg: piv.AlgRSA3072, Certificates: true}
			result, err := runCase(cfg, tc)
			if err == nil || result.Failure != "PROFILE" || result.MGM != 0 || result.Remaining != "NONE" {
				t.Fatalf("label preflight result %+v", result)
			}
			assertReadOnly(t, device, 0)
		})
	}
}
