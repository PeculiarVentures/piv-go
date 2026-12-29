package sim_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var neoOTPAID = []byte{0xa0, 0, 0, 5, 0x27, 0x20, 1}

func TestNEOIdentityVersionsAndSerialDiscovery(t *testing.T) {
	device, _ := createCard(t, store.NewMemory(), neoModel)
	client, runtime, conn := selectTestCard(t, device)
	adapter := runtime.Adapter.(*yubikey.Adapter)
	before := device.Info()
	if before.Model != "yubikey-neo-3.4.9" {
		t.Fatalf("device model = %q", before.Model)
	}
	if version, err := adapter.PIVVersion(runtime.Session); err != nil || version != "1.0.4" {
		t.Fatalf("PIV applet version = %q (%v)", version, err)
	}
	trace := recordYubiKeyAPDUs(runtime, conn)
	if version, err := adapter.OTPStatusVersion(runtime.Session); err != nil || version != "3.4.1" {
		t.Fatalf("OTP version = %q (%v)", version, err)
	}
	serial, err := adapter.SerialNumber(runtime.Session)
	if err != nil || len(serial) != 4 || binary.BigEndian.Uint32(serial) != before.Serial {
		t.Fatalf("SDK OTP serial discovery = %X (%v)", serial, err)
	}
	for _, frame := range *trace {
		if bytes.Contains(frame, []byte{0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17}) {
			t.Fatal("OTP version or serial discovery selected Management")
		}
	}
	if version, err := adapter.PIVVersion(runtime.Session); err != nil || version != "1.0.4" {
		t.Fatalf("PIV version after OTP discovery = %q (%v)", version, err)
	}
	if got := assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess); string(got) != "DFU enabled - FW version 3.4.9" {
		t.Fatalf("Management firmware banner = %q", got)
	}
	if after := device.Info(); after.Revision != before.Revision || !maps.Equal(after.Counters, before.Counters) {
		t.Fatal("read-only identity discovery changed card contents or counters")
	}
}

func TestNEOManagementDeselectAndConnectionState(t *testing.T) {
	for _, backend := range []string{"memory", "filesystem"} {
		t.Run(backend, func(t *testing.T) {
			device, _ := createCard(t, consumerRepository(t, backend), neoModel)
			conn, client := selectedCard(t, device)
			before := device.Info()
			assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
			for _, page := range []byte{0, 1} {
				for _, le := range []int{-1, 256} {
					assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0x1d, P1: page, Le: le}, iso7816.SwInsNotSupported)
				}
			}
			assertNEOAppletSelectionBlocked(t, client)
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			conn, err := device.Connect()
			if err != nil {
				t.Fatal(err)
			}
			client = piv.NewClient(conn)
			assertNEOAppletSelectionBlocked(t, client)
			response, err := conn.Transmit([]byte{0xa4, 4, 0, 8})
			if err != nil || !bytes.Equal(response, []byte{0x6d, 0}) {
				t.Fatalf("NEO deselect = %X (%v)", response, err)
			}
			if err := client.Select(); err != nil {
				t.Fatalf("PIV after deselect: %v", err)
			}
			otp := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xa4, P1: 4, Data: neoOTPAID, Le: 256}, iso7816.SwSuccess)
			if len(otp) != 10 || !bytes.Equal(otp[:3], []byte{3, 4, 1}) {
				t.Fatalf("OTP SELECT after deselect = %X", otp)
			}
			if err := client.Select(); err != nil {
				t.Fatalf("PIV after OTP: %v", err)
			}
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
			if after := device.Info(); after.Revision != before.Revision || !maps.Equal(after.Counters, before.Counters) {
				t.Fatal("applet transitions changed persistent data or credential counters")
			}
		})
	}
}

func TestNEOManagementDeselectPreservesManagementAuthorization(t *testing.T) {
	device, kit := createCard(t, store.NewMemory(), neoModel)
	_, client := selectedCard(t, device)
	const tag = 0x5fff9a
	value, err := piv.EncodePublicKeyObject(piv.AlgECCP256, lifecycleP256Key(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.Alg3DES, kit.MGM()); err != nil {
		t.Fatal(err)
	}
	assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
	deselect := &iso7816.Command{Cla: 0xa4, Ins: 0x04, P2: 0x08, Le: -1}
	assertLifecycleStatus(t, client, deselect, iso7816.SwInsNotSupported)
	if err := client.PutData(tag, value); err != nil {
		t.Fatalf("write after Management deselect: %v", err)
	}
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	if err := client.PutData(tag, []byte{0x53, 0}); !iso7816.IsStatus(err, iso7816.SwSecurityNotSatisfied) {
		t.Fatalf("write after explicit PIV selection: %v", err)
	}
	if got, err := client.GetData(tag); err != nil || !bytes.Equal(got, value) {
		t.Fatalf("written object after rejected clear: %X (%v)", got, err)
	}
}

func TestNEOManagementReinsertReturnsToPIV(t *testing.T) {
	device, _ := createCard(t, store.NewMemory(), neoModel)
	conn, client := selectedCard(t, device)
	before := device.Info()
	assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
	assertNEOAppletSelectionBlocked(t, client)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := device.Reinsert(); err != nil {
		t.Fatal(err)
	}
	_, client = selectedCard(t, device)
	assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
	otp := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xa4, P1: 4, Data: neoOTPAID, Le: 256}, iso7816.SwSuccess)
	if len(otp) < 3 || !bytes.Equal(otp[:3], []byte{3, 4, 1}) {
		t.Fatalf("OTP SELECT after reset = %X", otp)
	}
	if after := device.Info(); after.Revision != before.Revision || !maps.Equal(after.Counters, before.Counters) {
		t.Fatal("virtual card reset changed persisted data")
	}
}

func assertNEOAppletSelectionBlocked(t *testing.T, client *piv.Client) {
	t.Helper()
	fullPIV := []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}
	for _, selection := range []struct {
		name string
		aid  []byte
		le   int
		want uint16
	}{
		{"full PIV", fullPIV, -1, iso7816.SwInsNotSupported},
		{"full PIV with Le", fullPIV, 256, iso7816.SwWrongLength},
		{"PIV 9-byte AID", fullPIV[:9], -1, iso7816.SwInsNotSupported},
		{"PIV 9-byte AID with Le", fullPIV[:9], 256, iso7816.SwWrongLength},
		{"short PIV", fullPIV[:5], -1, iso7816.SwInsNotSupported},
		{"short PIV with Le", fullPIV[:5], 256, iso7816.SwWrongLength},
		{"OTP", neoOTPAID, -1, iso7816.SwInsNotSupported},
		{"OTP with Le", neoOTPAID, 256, iso7816.SwWrongLength},
	} {
		t.Run(selection.name, func(t *testing.T) {
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xa4, P1: 4, Data: selection.aid, Le: selection.le}, selection.want)
		})
	}
}

func TestYubiKey4ManagementCanReselectApplets(t *testing.T) {
	device, _ := createCard(t, store.NewMemory(), yubiKey4Model)
	_, client := selectedCard(t, device)
	for range 2 {
		assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
		if err := client.Select(); err != nil {
			t.Fatalf("YubiKey 4 PIV return from Management: %v", err)
		}
		assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
		assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xa4, P1: 4, Data: neoOTPAID, Le: 256}, iso7816.SwSuccess)
		if err := client.Select(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNEOManagementDeselectPreviousApplet(t *testing.T) {
	for _, tc := range []struct {
		name string
		aid  []byte
		want uint16
	}{
		{"reset", nil, 0x6e00},
		{"PIV", []byte{0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0}, 0x6d00},
		{"OTP", neoOTPAID, 0x9000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, _ := createCard(t, store.NewMemory(), neoModel)
			conn, err := device.Connect()
			if err != nil {
				t.Fatal(err)
			}
			client := piv.NewClient(conn)
			if tc.aid != nil {
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xa4, P1: 4, Data: tc.aid, Le: 256}, iso7816.SwSuccess)
			}
			for _, le := range []int{256, -1} {
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xa4, P1: 4, Data: selectYubiKeyManagement.Data, Le: le}, iso7816.SwSuccess)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			conn, err = device.Connect()
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				response, err := conn.Transmit([]byte{0xa4, 4, 0, 8})
				if err != nil || len(response) != 2 || binary.BigEndian.Uint16(response) != tc.want {
					t.Fatalf("deselect after %s = %X (%v), want %04X", tc.name, response, err, tc.want)
				}
			}
			client = piv.NewClient(conn)
			if tc.name == "PIV" {
				assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
			}
			if tc.name == "OTP" {
				status := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 3, Le: -1}, iso7816.SwSuccess)
				if len(status) != 6 || !bytes.Equal(status[:3], []byte{3, 4, 1}) {
					t.Fatalf("restored OTP status = %X", status)
				}
			}
			if err := client.Select(); err != nil {
				t.Fatalf("PIV after deselect: %v", err)
			}
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xfd, Le: -1}, iso7816.SwSuccess)
		})
	}
}

func TestNEODeselectCommandClassScope(t *testing.T) {
	for _, tc := range []struct {
		name, model string
		command     []byte
	}{
		{"NEO with Le", neoModel, []byte{0xa4, 4, 0, 8, 0}},
		{"NEO altered parameter", neoModel, []byte{0xa4, 4, 0, 9}},
		{"YubiKey 4", yubiKey4Model, []byte{0xa4, 4, 0, 8}},
		{"YubiKey 5", yubiKey543Model, []byte{0xa4, 4, 0, 8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, _ := createCard(t, store.NewMemory(), tc.model)
			conn, _ := selectedCard(t, device)
			if _, err := conn.Transmit(tc.command); !errors.Is(err, sim.ErrUnmodeled) {
				t.Fatalf("unsupported command %X returned %v", tc.command, err)
			}
		})
	}
}
