package sim_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func TestYubiKeyReadConfigWireForms(t *testing.T) {
	for _, tc := range []struct {
		model string
		pages int
		paged bool
	}{
		{yubiKey4Model, 2, false},
		{yubiKey543Model, 2, false},
		{yubiKey573Model, 1, false},
		{yubiKey574Model, 2, true},
	} {
		t.Run(tc.model, func(t *testing.T) {
			device, _ := createTestCard(t, store.NewMemory(), tc.model, "read-config")
			client, _, conn := selectTestCard(t, device)
			assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
			var first []byte
			for page := range tc.pages {
				command := []byte{0, 0x1d, byte(page), 0}
				withoutLe, err := conn.Transmit(command)
				if err != nil {
					t.Fatalf("page %d without Le: %v", page, err)
				}
				withLe, err := conn.Transmit(append(command, 0))
				if err != nil || !bytes.Equal(withoutLe, withLe) {
					t.Fatalf("page %d replies differ: without Le %X, with Le %X (%v)", page, withoutLe, withLe, err)
				}
				response, err := iso7816.ParseResponse(withLe)
				if err != nil || response.StatusWord() != iso7816.SwSuccess {
					t.Fatalf("page %d response = %X (%v)", page, withLe, err)
				}
				data := response.Data
				if len(data) == 0 || int(data[0]) != len(data)-1 {
					t.Fatalf("page %d length prefix = %X", page, data)
				}
				tags, err := iso7816.ParseAllTLV(data[1:])
				if err != nil {
					t.Fatal(err)
				}
				more := iso7816.FindTag(tags, 0x10)
				if tc.paged && page == 0 {
					if more == nil || !bytes.Equal(more.Value, []byte{1}) {
						t.Fatalf("first page does not advertise continuation: %X", data)
					}
				} else if more != nil {
					t.Fatalf("final page advertises another page: %X", data)
				}
				if page == 0 {
					first = withoutLe
				} else if bytes.Equal(first, withoutLe) == tc.paged {
					t.Fatalf("page 1 must repeat page 0=%t: first %X, second %X", !tc.paged, first, withoutLe)
				}
				if tc.paged && page == 1 {
					for _, tag := range []uint{0x14, 0x15} {
						mask := iso7816.FindTag(tags, tag)
						if mask == nil || !bytes.Equal(mask.Value, []byte{0, 0}) {
							t.Fatalf("second-page FIPS mask %X = %v", tag, mask)
						}
					}
				}
			}
			if err := client.Select(); err != nil {
				t.Fatalf("restore PIV after READ CONFIG: %v", err)
			}
		})
	}
}

func TestYubiKeyReadConfigKeepsUnmodeledFormsBounded(t *testing.T) {
	for _, model := range []string{yubiKey4Model, yubiKey543Model, yubiKey573Model, yubiKey574Model} {
		for _, tc := range []struct {
			name    string
			command []byte
		}{
			{"short nonzero Le", []byte{0, 0x1d, 0, 0, 1}},
			{"extended Le", []byte{0, 0x1d, 0, 0, 0, 1, 0}},
			{"page 2", []byte{0, 0x1d, 2, 0}},
		} {
			t.Run(model+"/"+tc.name, func(t *testing.T) {
				device, _ := createCard(t, store.NewMemory(), model)
				conn, client := selectedCard(t, device)
				assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
				if _, err := conn.Transmit(tc.command); !errors.Is(err, sim.ErrUnmodeled) {
					t.Fatalf("READ CONFIG %X = %v, want unmodeled exchange", tc.command, err)
				}
			})
		}
	}
	for _, command := range [][]byte{{0, 0x1d, 1, 0}, {0, 0x1d, 1, 0, 0}} {
		device, _ := createCard(t, store.NewMemory(), yubiKey573Model)
		conn, client := selectedCard(t, device)
		assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
		if _, err := conn.Transmit(command); !errors.Is(err, sim.ErrUnmodeled) {
			t.Fatalf("5.7.3 second page %X = %v, want unmodeled exchange", command, err)
		}
	}
}

func TestYubiKeyReadConfigLeZeroDeviceDiscovery(t *testing.T) {
	device, _ := createTestCard(t, store.NewMemory(), yubiKey4Model, "read-config-discovery")
	_, rt, conn := selectTestCard(t, device)
	card := &readConfigLeZeroCard{Conn: conn}
	rt.Session.Client = piv.NewClient(card)
	adapter := rt.Adapter.(*yubikey.Adapter)
	info, err := adapter.ReadDeviceInfo(t.Context(), rt.Session)
	if err != nil || info.PIVVersion != "4.2.8" || info.FirmwareVersion != "4.2.8" ||
		!info.HasSerial || info.Serial != device.Info().Serial || info.USBSupported != 0x3f || info.USBEnabled != 0x3f {
		t.Fatalf("device discovery with Le=00 = %+v (%v)", info, err)
	}
	if !slices.Equal(card.pages, []byte{0}) {
		t.Fatalf("discovery pages = %v, want [0]", card.pages)
	}
	if version, err := adapter.PIVVersion(rt.Session); err != nil || version != "4.2.8" {
		t.Fatalf("PIV after device discovery = %q (%v)", version, err)
	}
}

func TestYubiKeyReadConfigLeZeroFIPSPreflight(t *testing.T) {
	for _, tc := range []struct {
		model   string
		version string
		pages   []byte
	}{
		{yubiKey573Model, "5.7.3", []byte{0}},
		{yubiKey574Model, "5.7.4", []byte{0, 1}},
	} {
		t.Run(tc.model, func(t *testing.T) {
			device, kit := createTestCard(t, store.NewMemory(), tc.model, "read-config-preflight")
			_, rt, conn := selectTestCard(t, device)
			card := &readConfigLeZeroCard{Conn: conn}
			rt.Session.Client = piv.NewClient(card)
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter := rt.Adapter.(*yubikey.Adapter)
			key, err := adapter.GenerateKey(rt.Session, 0x95, piv.AlgX25519, 0, 0)
			if err != nil {
				t.Fatalf("X25519 preflight with Le=00: %v", err)
			}
			if algorithm, err := piv.PublicKeyAlgorithm(key); err != nil || algorithm != piv.AlgX25519 {
				t.Fatalf("generated algorithm = %X (%v)", algorithm, err)
			}
			if !slices.Equal(card.pages, tc.pages) {
				t.Fatalf("FIPS preflight pages = %v, want %v", card.pages, tc.pages)
			}
			if version, err := adapter.PIVVersion(rt.Session); err != nil || version != tc.version {
				t.Fatalf("PIV after FIPS preflight = %q (%v)", version, err)
			}
		})
	}
}

type readConfigLeZeroCard struct {
	*sim.Conn
	pages []byte
}

func (card *readConfigLeZeroCard) Transmit(command []byte) ([]byte, error) {
	if len(command) == 4 && command[0] == 0 && command[1] == 0x1d && command[3] == 0 {
		card.pages = append(card.pages, command[2])
		command = append(bytes.Clone(command), 0)
	}
	return card.Conn.Transmit(command)
}

func (card *readConfigLeZeroCard) DirectAPDUResponses(transport any) bool {
	return card == transport
}
