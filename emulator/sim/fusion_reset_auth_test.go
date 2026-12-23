package sim_test

import (
	"bytes"
	"crypto/aes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	fusionManagementObject   = 0xff840b
	fusionReplacementTestKey = "test-key-rotated"
)

func TestFusionResetSelectionPreservesManagementAuthorization(t *testing.T) {
	device, kit := createTestCardFromSpec(t, store.NewMemory(), "fusion-reset-select", populatedFusionImage(t))
	conn, client := selectedCard(t, device)
	if err := conn.Begin(); err != nil {
		t.Fatal(err)
	}
	before := device.Info().Revision
	clear := []byte{0x53, 0}
	fusionImportPut(t, conn, piv.ObjectCHUID, clear, 0x6982)
	assertFusionObjectPair(t, client, piv.ObjectCHUID, 0xfff302, true)
	fusionImportAuthenticate(t, conn, kit.MGM())
	selectFusionAdmin(t, conn)
	fusionImportExchange(t, conn, []byte{0x81, 0xcb, 0xdf, 0x30, 0x08}, 0x9000, 8)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	assertPINSession(t, client, true, -1)
	challenge := fusionImportChallenge(t, conn)
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	assertPINSession(t, client, false, 5)
	fusionImportExchange(t, conn, []byte{0x81, 0xcb, 0xdf, 0x35, 0x00}, 0x9000, 81)
	fusionImportPut(t, conn, piv.ObjectCHUID, clear, 0x9000)
	assertFusionObjectPair(t, client, piv.ObjectCHUID, 0xfff302, false)
	assertFusionManagementResponse(t, conn, kit.MGM(), challenge, 0x6985)
	if err := conn.End(); err != nil {
		t.Fatal(err)
	}
	if device.Info().Revision != before+1 {
		t.Fatal("reselections or failed authorization changed persistent state")
	}
}

func TestFusionResetSelectionRequiresScopedManagementAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name        string
		image       string
		transaction bool
		admin       bool
	}{
		{"without transaction", "fusion-public@1", false, true},
		{"without admin selection", "fusion-public@1", true, false},
		{"split profile", "split-public@1", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), tc.image, "fusion-select-scope")
			conn, client := selectedCard(t, device)
			if tc.transaction {
				if err := conn.Begin(); err != nil {
					t.Fatal(err)
				}
			}
			fusionImportAuthenticate(t, conn, kit.MGM())
			if tc.admin {
				selectFusionAdmin(t, conn)
			}
			if err := client.Select(); err != nil {
				t.Fatal(err)
			}
			fusionImportPut(t, conn, piv.ObjectCHUID, []byte{0x53, 0}, 0x6982)
			if tc.transaction {
				if err := conn.End(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}

	for _, reconnect := range []bool{false, true} {
		name := "new transaction"
		if reconnect {
			name = "new connection"
		}
		t.Run(name, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), "fusion-public@1", "fusion-select-boundary")
			conn, client := selectedCard(t, device)
			if err := conn.Begin(); err != nil {
				t.Fatal(err)
			}
			fusionImportAuthenticate(t, conn, kit.MGM())
			selectFusionAdmin(t, conn)
			if reconnect {
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				var err error
				conn, err = device.Connect()
				if err != nil {
					t.Fatal(err)
				}
				client = piv.NewClient(conn)
			} else if err := conn.End(); err != nil {
				t.Fatal(err)
			}
			if err := conn.Begin(); err != nil {
				t.Fatal(err)
			}
			selectFusionAdmin(t, conn)
			if err := client.Select(); err != nil {
				t.Fatal(err)
			}
			fusionImportPut(t, conn, piv.ObjectCHUID, []byte{0x53, 0}, 0x6982)
			if err := conn.End(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFusionResetAbsentObjectClears(t *testing.T) {
	for _, tc := range []struct {
		name            string
		tag             uint
		readSW, clearSW uint16
	}{
		{"CCC", piv.ObjectCCC, 0x6a80, 0x9000},
		{"PIV authentication key tag", piv.ObjectPIVAuthKey, 0x6a82, 0x6a82},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createCard(t, store.NewMemory(), "fusion-public@1")
			conn, client := selectedCard(t, device)
			clear := []byte{0x53, 0}
			before := device.Info().Revision
			assertFusionPublicStatus(t, client, tc.tag, tc.readSW)
			if err := client.PutData(tc.tag, clear); !iso7816.IsStatus(err, 0x6982) {
				t.Fatalf("unauthorized clear = %v, want 6982", err)
			}
			fusionImportAuthenticate(t, conn, kit.MGM())
			err := client.PutData(tc.tag, clear)
			sw, direct := piv.CommandResponseStatus(err)
			if err == nil {
				sw, direct = iso7816.SwSuccess, true
			}
			if !direct || sw != tc.clearSW {
				t.Fatalf("authorized clear = %v, want %04X", err, tc.clearSW)
			}
			if err := client.PutData(tc.tag, []byte{0x53, 0x01, 0x42}); !errors.Is(err, sim.ErrUnmodeled) {
				t.Fatalf("nonempty write = %v, want ErrUnmodeled", err)
			}
			if device.Info().Revision != before {
				t.Fatal("absence-only object write changed persistent state")
			}
		})
	}
}

func TestFusionResetManagementKeyWrite(t *testing.T) {
	const id = "fusion-reset-mgm"
	repo := store.NewMemory()
	device, kit := createCardFromSpec(t, repo, id, populatedFusionImage(t))
	conn, client := selectedCard(t, device)
	if err := conn.Begin(); err != nil {
		t.Fatal(err)
	}
	selectFusionAdmin(t, conn)
	metadata := iso7816.Command{Cla: 0x81, Ins: 0xcb, P1: 0x3f, P2: 0xff, Le: 256,
		Data: iso7816.EncodeTLV(0x4d, iso7816.EncodeTag(fusionManagementObject))}
	beforeMetadata := fusionImportExchange(t, conn, metadata.Bytes(), 0x9000, 40)
	before := device.Info().Revision
	key := []byte(fusionReplacementTestKey)
	value := fusionManagementKeyObject(piv.AlgAES128, key)
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	fusionImportPut(t, conn, fusionManagementObject, value, 0x6982)
	fusionImportAuthenticate(t, conn, kit.MGM())
	for _, tc := range []struct {
		name  string
		value []byte
	}{
		{"wrong algorithm", fusionManagementKeyObject(piv.AlgAES192, key)},
		{"invalid key length", fusionManagementKeyObject(piv.AlgAES128, key[:15])},
		{"truncated object", value[:len(value)-1]},
		{"trailing TLV", append(bytes.Clone(value), 0x80, 0x01, piv.AlgAES128)},
		{"unexpected key field", iso7816.EncodeTLV(0x7f4a, append([]byte{0x80, 0x01, piv.AlgAES128}, iso7816.EncodeTLV(0x91, key)...))},
		{"wrong template", iso7816.EncodeTLV(0x7f4b, value[3:])},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fusionImportPut(t, conn, fusionManagementObject, tc.value, 0x6a80)
			if device.Info().Revision != before {
				t.Fatal("rejected management key write changed persistent state")
			}
		})
	}
	frame := fusionImportPutFrames(fusionManagementObject, value, false)[0]
	data := frame[5 : len(frame)-1]
	wrongLe := append(bytes.Clone(frame[:len(frame)-1]), 0x01)
	extended := append([]byte{0x00, 0xdb, 0x3f, 0xff, 0, 0, byte(len(data))}, data...)
	fusionImportExchange(t, conn, wrongLe, 0x6a80, 0)
	fusionImportExchange(t, conn, extended, 0x6a80, 0)
	selector, object := data[:5], data[5:]
	first := append([]byte{0x10, 0xdb, 0x3f, 0xff, byte(len(selector))}, selector...)
	last := append([]byte{0x00, 0xdb, 0x3f, 0xff, byte(len(object))}, object...)
	fusionImportExchange(t, conn, first, 0x9000, 0)
	fusionImportExchange(t, conn, append(last, 0x00), 0x6a80, 0)
	if device.Info().Revision != before {
		t.Fatal("rejected management key framing changed persistent state")
	}
	fusionImportAuthenticate(t, conn, kit.MGM())
	challenge := fusionImportChallenge(t, conn)
	fusionImportExchange(t, conn, frame, 0x9000, 0)
	if device.Info().Revision != before+1 {
		t.Fatal("management key write did not commit exactly one revision")
	}
	events := device.Events()
	if len(events) == 0 {
		t.Fatal("missing management key write event")
	}
	write := events[len(events)-1]
	if write.Class != sim.CommandPutDataFinal || write.Selector != "FF840B" ||
		write.SW != 0x9000 || write.RevisionBefore != before || write.RevisionAfter != before+1 {
		t.Fatal("management key write event did not identify the committed change")
	}
	fusionImportPut(t, conn, piv.ObjectCHUID, []byte{0x53, 0}, 0x6982)
	fusionImportPut(t, conn, fusionManagementObject, value, 0x6982)
	assertFusionManagementResponse(t, conn, key, challenge, 0x6985)
	if got := fusionImportExchange(t, conn, metadata.Bytes(), 0x9000, 40); !bytes.Equal(got, beforeMetadata) {
		t.Fatal("management metadata changed after rotation")
	}
	if err := conn.End(); err != nil {
		t.Fatal(err)
	}
	// Standard GET DATA has no binding for the admin credential object.
	if _, err := client.GetData(fusionManagementObject); !errors.Is(err, sim.ErrUnmodeled) {
		t.Fatal("standard GET DATA exposed a management credential object")
	}
	assertFusionManagementEventsRedacted(t, device, key)
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, id)
	conn, client = selectedCard(t, device)
	if err := client.AuthenticateManagementKeyWithAlgorithm(piv.AlgAES128, kit.MGM()); !iso7816.IsStatus(err, 0x6985) {
		t.Fatal("original management key was not rejected after reopen")
	}
	fusionImportAuthenticate(t, conn, key)
	fusionImportPut(t, conn, piv.ObjectCHUID, []byte{0x53, 0}, 0x9000)
}

func TestSplitProfileDoesNotModelFusionResetWrites(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tag   uint
		value []byte
	}{
		{"management key", fusionManagementObject, fusionManagementKeyObject(piv.AlgAES128, []byte(fusionReplacementTestKey))},
		{"CCC", piv.ObjectCCC, []byte{0x53, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device, kit := createCard(t, store.NewMemory(), "split-public@1")
			conn, client := selectedCard(t, device)
			selectFusionAdmin(t, conn)
			fusionImportAuthenticate(t, conn, kit.MGM())
			before := device.Info().Revision
			if err := client.PutData(tc.tag, tc.value); !errors.Is(err, sim.ErrUnmodeled) {
				t.Fatalf("split profile modeled the Fusion reset write to %X", tc.tag)
			}
			if device.Info().Revision != before {
				t.Fatal("unmodeled reset write changed persistent state")
			}
		})
	}
}

func fusionManagementKeyObject(algorithm byte, key []byte) []byte {
	inner := append(iso7816.EncodeTLV(0x80, []byte{algorithm}), iso7816.EncodeTLV(0x90, key)...)
	return iso7816.EncodeTLV(0x7f4a, inner)
}

func assertFusionManagementResponse(t *testing.T, conn *sim.Conn, key, challenge []byte, status uint16) {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	response := make([]byte, aes.BlockSize)
	block.Encrypt(response, challenge)
	cmd := iso7816.Command{Ins: 0x87, P1: piv.AlgAES128, P2: byte(piv.SlotManagement), Le: 256,
		Data: iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x82, response))}
	fusionImportExchange(t, conn, cmd.Bytes(), status, 0)
}

func assertFusionManagementEventsRedacted(t *testing.T, device *sim.Device, key []byte) {
	t.Helper()
	encoded, err := json.Marshal(device.Events())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, key) || bytes.Contains(encoded, []byte(base64.StdEncoding.EncodeToString(key))) ||
		bytes.Contains(bytes.ToLower(encoded), []byte(hex.EncodeToString(key))) {
		t.Fatal("simulator events contained the replacement management key")
	}
}
