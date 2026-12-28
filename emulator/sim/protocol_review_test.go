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

func TestPINChangeUpdatesSessionStatus(t *testing.T) {
	for _, model := range []string{neoModel, fusionModel} {
		t.Run(model, func(t *testing.T) {
			spec := sim.Spec{Model: model}
			if model == neoModel {
				spec.Slots = map[piv.Slot]sim.Slot{piv.SlotAuthentication: {Key: piv.AlgECCP256}}
			}
			d, kit := createCardFromSpec(t, store.NewMemory(), "card", spec)
			conn, client := selectedCard(t, d)
			max := d.Info().Counters["pin"].Limit
			sign := privateOperationAPDU(piv.AlgECCP256, piv.SlotAuthentication, true, 0x81, make([]byte, 32))
			assertAuthorized := func(authorized bool, remaining int) {
				t.Helper()
				if model == fusionModel {
					if authorized {
						remaining = -1
					}
					assertPINSession(t, client, authorized, remaining)
					return
				}
				assertPINSession(t, client, false, remaining)
				want := uint16(iso7816.SwSecurityNotSatisfied)
				if authorized {
					want = iso7816.SwSuccess
				}
				assertAPDUStatus(t, conn, sign, want)
			}
			assertAuthorized(false, max)
			const newPIN = "591437"
			if err := client.ChangePIN(kit.PIN(), newPIN); err != nil {
				t.Fatal(err)
			}
			fusion := model == fusionModel
			assertAuthorized(fusion, max)
			if err := client.VerifyPIN(newPIN); err != nil {
				t.Fatal(err)
			}
			assertAuthorized(true, max)
			revision := d.Info().Revision

			invalid := bytes.Repeat([]byte{0xff}, 8)
			assertAPDUStatus(t, conn, &iso7816.Command{Ins: 0x20, P2: 0x80, Data: invalid, Le: -1}, 0x6a80)
			assertAuthorized(fusion, max)
			if err := client.VerifyPIN(newPIN); err != nil {
				t.Fatal(err)
			}
			assertAPDUStatus(t, conn, &iso7816.Command{Ins: 0x24, P2: 0x80, Data: append(reference(newPIN), invalid...), Le: -1}, 0x6a80)
			assertAuthorized(true, max)
			if info := d.Info(); info.Revision != revision || info.Counters["pin"].Left != max {
				t.Fatalf("malformed PIN command changed persistent state: %+v", info)
			}
			if err := client.ChangePIN(kit.PIN(), "438625"); !iso7816.IsStatus(err, 0x63c0|uint16(max-1)) {
				t.Fatalf("wrong old PIN returned %v", err)
			}
			assertAuthorized(false, max-1)
			if d.Info().Revision != revision+1 {
				t.Fatal("wrong old PIN should persist exactly one attempt")
			}
			if err := client.VerifyPIN(newPIN); err != nil {
				t.Fatal("wrong old PIN changed the active credential")
			}
		})
	}
}

func TestPINResetPreservesAuthorizationOnSuccessAndFormatError(t *testing.T) {
	for _, verified := range []bool{false, true} {
		label := "given-unverified"
		if verified {
			label = "given-verified"
		}
		t.Run(label, func(t *testing.T) {
			d, kit := createCard(t, store.NewMemory(), fusionModel)
			conn, client := selectedCard(t, d)
			if verified {
				if err := client.VerifyPIN(kit.PIN()); err != nil {
					t.Fatal(err)
				}
			}
			remaining := 5
			if verified {
				remaining = -1
			}
			const newPUK, newPIN = "29583476", "684129"
			if err := client.ChangePUK(kit.PUK(), newPUK); err != nil {
				t.Fatal(err)
			}
			assertPINSession(t, client, verified, remaining)
			revision := d.Info().Revision
			invalid := bytes.Repeat([]byte{0xff}, 8)
			assertAPDUStatus(t, conn, &iso7816.Command{Ins: 0x2c, P2: 0x80, Data: append(reference(newPUK), invalid...), Le: -1}, 0x6a80)
			assertPINSession(t, client, verified, remaining)
			if info := d.Info(); info.Revision != revision || info.Counters["puk"].Left != 5 || info.Counters["pin"].Left != 5 {
				t.Fatalf("malformed reset changed persistent state: %+v", info)
			}
			if err := client.UnblockPIN(newPUK, newPIN); err != nil {
				t.Fatal(err)
			}
			assertPINSession(t, client, verified, remaining)
			if d.Info().Revision != revision+1 {
				t.Fatal("reset should publish the new PIN once")
			}
			if err := client.UnblockPIN(kit.PUK(), "316259"); !iso7816.IsStatus(err, 0x63c4) {
				t.Fatalf("wrong PUK returned %v", err)
			}
			assertPINSession(t, client, false, 5)
			if info := d.Info(); info.Revision != revision+2 || info.Counters["puk"].Left != 4 || info.Counters["pin"].Left != 5 {
				t.Fatalf("wrong PUK did not persist exactly one PUK attempt: %+v", info)
			}
			if err := client.VerifyPIN(newPIN); err != nil {
				t.Fatal("wrong PUK changed the active PIN")
			}
		})
	}
}

func TestPublicObjectAbsenceIsModelSpecific(t *testing.T) {
	for _, tc := range []struct {
		model string
		cccSW uint16
		keySW uint16
	}{
		{fusionModel, 0x6a80, 0x6a80},
		{neoModel, 0, 0x6a82},
	} {
		t.Run(tc.model, func(t *testing.T) {
			d, _ := createCard(t, store.NewMemory(), tc.model)
			conn, client := selectedCard(t, d)
			if _, err := client.GetData(piv.ObjectCertPIVAuth); !iso7816.IsStatus(err, tc.keySW) {
				t.Fatalf("missing slot certificate returned %v", err)
			}
			if tc.cccSW != 0 {
				if _, err := client.GetData(0x5fc107); !iso7816.IsStatus(err, tc.cccSW) {
					t.Fatalf("known absent CCC returned %v", err)
				}
			} else {
				assertUnmodeledObject(t, d, client, 0x5fc107)
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				_, client = selectedCard(t, d)
			}
			assertUnmodeledObject(t, d, client, 0x5fc1fe)
		})
	}
}

func TestChainedPutDataFinalLeForms(t *testing.T) {
	for _, tc := range []struct {
		name string
		le   int
	}{{"standard", -1}, {"client", 256}} {
		t.Run(tc.name, func(t *testing.T) {
			d, kit := createCard(t, store.NewMemory(), fusionModel)
			conn, client := selectedCard(t, d)
			if err := client.AuthenticateManagementKey(kit.MGM()); err != nil {
				t.Fatal(err)
			}
			const tag = 0x5fc102
			desired := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0x6b}, 320))
			payload := append(iso7816.EncodeTLV(0x5c, iso7816.EncodeTag(tag)), desired...)
			revision := d.Info().Revision
			first := iso7816.Command{Cla: 0x10, Ins: 0xdb, P1: 0x3f, P2: 0xff, Data: payload[:200], Le: -1}
			assertAPDUStatus(t, conn, &first, 0x9000)
			if d.Info().Revision != revision {
				t.Fatal("intermediate APDU unexpectedly published a revision")
			}
			last := iso7816.Command{Ins: 0xdb, P1: 0x3f, P2: 0xff, Data: payload[200:], Le: tc.le}
			assertAPDUStatus(t, conn, &last, 0x9000)
			value := testReadObject(t, client, tag)
			if d.Info().Revision != revision+1 || !bytes.Equal(value, desired) {
				t.Fatal("final APDU did not publish the complete object once")
			}
			value[0] ^= 0xff
			if !bytes.Equal(testReadObject(t, client, tag), desired) {
				t.Fatal("modifying the read response changed the persisted object")
			}
			if err := client.PutData(tag, desired); err != nil || d.Info().Revision != revision+1 {
				t.Fatalf("identical write was not idempotent: %v", err)
			}
			if err := d.InjectFault(sim.Fault{Class: sim.CommandPutDataFinal, Point: sim.FaultAbortBeforeCommit, Occurrence: 1}); err != nil {
				t.Fatal(err)
			}
			if err := client.PutData(tag, []byte{0x53, 0}); !errors.Is(err, sim.ErrTransport) {
				t.Fatalf("aborted write returned %v", err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			_, client = selectedCard(t, d)
			if d.Info().Revision != revision+1 || !bytes.Equal(testReadObject(t, client, tag), desired) {
				t.Fatal("aborted command modified the existing card's cells")
			}
		})
	}
}

func assertPINSession(t *testing.T, client *piv.Client, verified bool, left int) {
	t.Helper()
	status, err := client.PINStatus(piv.PINTypeCard)
	if err != nil || status.Verified != verified || status.RetriesLeft != left {
		t.Fatalf("PIN status = %+v, %v; want verified=%t, left=%d", status, err, verified, left)
	}
}

func reference(value string) []byte {
	result := bytes.Repeat([]byte{0xff}, 8)
	copy(result, value)
	return result
}

func assertAPDUStatus(t *testing.T, conn *sim.Conn, cmd *iso7816.Command, want uint16) {
	t.Helper()
	raw, err := conn.Transmit(cmd.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	response, err := iso7816.ParseResponse(raw)
	if err != nil || response.StatusWord() != want {
		t.Fatalf("APDU %02X response = %X, %v; want %04X", cmd.Ins, raw, err, want)
	}
}

func assertUnmodeledObject(t *testing.T, d *sim.Device, client *piv.Client, tag uint) {
	t.Helper()
	if _, err := client.GetData(tag); !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatalf("GET DATA %06X returned %v; want ErrUnmodeled", tag, err)
	} else if _, ok := iso7816.StatusWordFromError(err); ok {
		t.Fatalf("unmodeled GET DATA %06X produced a card status", tag)
	}
	if !errors.Is(d.Problems(), sim.ErrUnmodeled) {
		t.Fatalf("unmodeled GET DATA %06X was lost from diagnostics", tag)
	}
}
