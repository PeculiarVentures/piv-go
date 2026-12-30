package sim_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func TestYubiKey543PublicObjectReads(t *testing.T) {
	device, kit := createTestCard(t, store.NewMemory(), yubiKey543Model, "public-object-reads")
	conn, client := selectedCard(t, device)
	revision := device.Info().Revision
	discovery := []byte{
		0x7e, 0x12, 0x4f, 0x0b, 0xa0, 0x00, 0x00, 0x03, 0x08, 0x00,
		0x00, 0x10, 0x00, 0x01, 0x00, 0x5f, 0x2f, 0x02, 0x40, 0x00,
	}
	for _, tc := range []struct {
		command []byte
		data    []byte
		sw      uint16
	}{
		{[]byte{0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e}, discovery, 0x9000},
		{[]byte{0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0}, discovery, 0x9000},
		{[]byte{0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 1}, discovery[:1], 0x6113},
		{[]byte{0, 0xcb, 0x3f, 0xff, 0, 0, 3, 0x5c, 1, 0x7e, 0, 1}, discovery[:1], 0x6113},
		{[]byte{0, 0xcb, 0x3f, 0xff, 0, 0, 3, 0x5c, 1, 0x7e, 0, 0}, discovery, 0x9000},
		{[]byte{0, 0xcb, 0x3f, 0xff, 4, 0x5c, 2, 0x7f, 0x61}, nil, 0x6a82},
		{[]byte{0, 0xcb, 0x3f, 0xff, 4, 0x5c, 2, 0x7f, 0x61, 0}, nil, 0x6a82},
		{[]byte{0, 0xcb, 0x3f, 0xff, 4, 0x5c, 2, 0x7f, 0x61, 1}, nil, 0x6a82},
	} {
		assertYubiKeyReadFrame(t, conn, tc.command, tc.data, tc.sw)
		if tc.sw == 0x6113 {
			assertYubiKeyReadFrame(t, conn, []byte{0, 0xc0, 0, 0, 0x13}, discovery[1:], 0x9000)
		}
		assertYubiKey543ReadVersion(t, conn)
	}
	for _, verify := range []bool{false, true} {
		if verify {
			if err := client.VerifyPIN(kit.PIN()); err != nil {
				t.Fatal(err)
			}
		}
		assertYubiKey543Read(t, client, 0x7e, discovery, iso7816.SwSuccess)
		assertYubiKey543ReadVersion(t, conn)
		assertYubiKey543Read(t, client, 0x7f61, nil, iso7816.SwFileNotFound)
		assertYubiKey543ReadVersion(t, conn)
	}
	assertCredentialCounts(t, device, 3, 3)
	if device.Info().Revision != revision {
		t.Fatal("public object reads changed persisted state")
	}
}

func TestYubiKey543MetadataParameters(t *testing.T) {
	device, _ := createTestCard(t, store.NewMemory(), yubiKey543Model, "metadata-parameters")
	conn, _ := selectedCard(t, device)
	revision := device.Info().Revision
	retryMetadata := []byte{0x01, 1, 0xff, 0x05, 1, 1, 0x06, 2, 3, 3}
	managementMetadata := []byte{0x01, 1, 0x03, 0x02, 2, 0, 1, 0x05, 1, 1}
	for _, tc := range []struct {
		ref  byte
		data []byte
		sw   uint16
	}{
		{0x00, nil, 0x6a88},
		{0x80, retryMetadata, 0x9000},
		{0x81, retryMetadata, 0x9000},
		{0x82, nil, 0x6a88},
		{0x96, nil, 0x6a88},
		{0x9a, nil, 0x6a88},
		{0x9b, managementMetadata, 0x9000},
		{0xff, nil, 0x6a88},
	} {
		for _, p1 := range []byte{0, 1, 2, 0xff} {
			for _, form := range []struct {
				body  []byte
				split bool
			}{
				{nil, false},
				{[]byte{0}, false},
				{[]byte{1}, true},
				{[]byte{0xff}, false},
				{[]byte{0, 0, 1}, true},
				{[]byte{0, 1, 0}, false},
				{[]byte{0, 0, 0}, false},
			} {
				cmd := append([]byte{0, 0xf7, p1, tc.ref}, form.body...)
				if form.split && len(tc.data) != 0 {
					assertYubiKeyReadFrame(t, conn, cmd, tc.data[:1], 0x6109)
					assertYubiKeyReadFrame(t, conn, []byte{0, 0xc0, 0, 0, 9}, tc.data[1:], 0x9000)
				} else {
					assertYubiKeyReadFrame(t, conn, cmd, tc.data, tc.sw)
				}
				assertYubiKey543ReadVersion(t, conn)
			}
			assertYubiKeyReadFrame(t, conn, []byte{0, 0xf7, p1, tc.ref, 1, 0}, nil, 0x6a80)
			assertYubiKey543ReadVersion(t, conn)
			assertYubiKeyReadFrame(t, conn, []byte{0, 0xf7, p1, tc.ref, 1, 0, 0}, nil, 0x6a80)
			assertYubiKey543ReadVersion(t, conn)
		}
	}
	for _, cmd := range [][]byte{
		{0, 0xf7, 0, 0x80, 2, 0, 0},
		{0, 0xf7, 0, 0x80, 0, 0, 2, 0, 0},
	} {
		assertYubiKeyReadFrame(t, conn, cmd, retryMetadata, 0x9000)
		assertYubiKey543ReadVersion(t, conn)
	}
	assertCredentialCounts(t, device, 3, 3)
	if device.Info().Revision != revision {
		t.Fatal("metadata reads changed persisted state")
	}
}

func TestYubiKey543MetadataAbsentReferences(t *testing.T) {
	device, _ := createTestCard(t, store.NewMemory(), yubiKey543Model, "metadata-absent-references")
	conn, _ := selectedCard(t, device)
	revision := device.Info().Revision
	for ref := range 256 {
		switch ref {
		case 0x80, 0x81, 0x9b, 0xf9:
			continue
		}
		assertYubiKeyReadFrame(t, conn, []byte{0, 0xf7, 0, byte(ref)}, nil, 0x6a88)
		assertYubiKey543ReadVersion(t, conn)
	}
	if device.Info().Revision != revision {
		t.Fatal("metadata refusals changed persisted state")
	}
}

func TestYubiKey543MetadataRequestData(t *testing.T) {
	device, _ := createTestCard(t, store.NewMemory(), yubiKey543Model, "metadata-request-data")
	conn, _ := selectedCard(t, device)
	metadata := []byte{0x01, 1, 0xff, 0x05, 1, 1, 0x06, 2, 3, 3}
	for _, ref := range []byte{0x05, 0x80} {
		for _, extended := range []bool{false, true} {
			for _, size := range []byte{1, 2, 3, 4, 8} {
				cmd := []byte{0, 0xf7, 1, ref}
				if extended {
					cmd = append(cmd, 0, 0)
				}
				cmd = append(cmd, size)
				cmd = append(cmd, bytes.Repeat([]byte{0xa5}, int(size))...)
				assertMetadataRequestData(t, conn, cmd, ref, size, metadata, false)
				// Add Le=1 after the body in the corresponding APDU encoding.
				if extended {
					cmd = append(cmd, 0)
				}
				cmd = append(cmd, 1)
				assertMetadataRequestData(t, conn, cmd, ref, size, metadata, true)
			}
		}
	}
}

func assertMetadataRequestData(t *testing.T, conn *sim.Conn, cmd []byte, ref, size byte, metadata []byte, hasLe bool) {
	t.Helper()
	switch {
	case size == 1:
		assertYubiKeyReadFrame(t, conn, cmd, nil, 0x6a80)
	case ref != 0x80:
		assertYubiKeyReadFrame(t, conn, cmd, nil, 0x6a88)
	case hasLe:
		assertYubiKeyReadFrame(t, conn, cmd, metadata[:1], 0x6109)
		assertYubiKeyReadFrame(t, conn, []byte{0, 0xc0, 0, 0, 9}, metadata[1:], 0x9000)
	default:
		assertYubiKeyReadFrame(t, conn, cmd, metadata, 0x9000)
	}
	assertYubiKey543ReadVersion(t, conn)
}

func TestYubiKey543MetadataAttestationFrames(t *testing.T) {
	device, _ := createTestCard(t, store.NewMemory(), yubiKey543Model, "metadata-attestation-frames")
	conn, client := selectedCard(t, device)
	// Use the SDK's reassembly of the simulated issuer metadata as the payload
	// reference. The issuer public key is specific to the simulator.
	data := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: 0xf9, Le: -1}, 0x9000)
	if len(data) != 279 {
		t.Fatalf("F9 metadata size = %d, want 279", len(data))
	}
	for _, tc := range []struct {
		body      []byte
		firstSize int
		firstSW   uint16
	}{
		{nil, 256, 0x6117},
		{[]byte{0}, 256, 0x6117},
		{[]byte{1}, 1, 0x6100},
		{[]byte{0xff}, 255, 0x6118},
		{[]byte{0, 0, 1}, 1, 0x6100},
		{[]byte{0, 1, 0}, 256, 0x6117},
		{[]byte{0, 1, 1}, 257, 0x6116},
		{[]byte{0, 1, 0x16}, 278, 0x6101},
		{[]byte{0, 1, 0x17}, 279, 0x9000},
		{[]byte{0, 0, 0}, 279, 0x9000},
		{[]byte{2, 0xa5, 0xa5}, 256, 0x6117},
		{[]byte{0, 0, 2, 0xa5, 0xa5}, 279, 0x9000},
		{[]byte{0, 0, 2, 0xa5, 0xa5, 1, 1}, 257, 0x6116},
	} {
		cmd := append([]byte{0, 0xf7, 1, 0xf9}, tc.body...)
		assertYubiKeyReadFrame(t, conn, cmd, data[:tc.firstSize], tc.firstSW)
		offset := tc.firstSize
		if tc.firstSW == 0x6100 {
			assertYubiKeyReadFrame(t, conn, []byte{0, 0xc0, 0, 0, 0}, data[1:257], 0x6116)
			offset = 257
		}
		if offset < len(data) {
			assertYubiKeyReadFrame(t, conn, []byte{0, 0xc0, 0, 0, byte(len(data) - offset)}, data[offset:], 0x9000)
		}
		assertYubiKey543ReadVersion(t, conn)
	}
}

func TestYubiKey543PublicReadScope(t *testing.T) {
	for _, model := range []string{yubiKey573Model, yubiKey574Model} {
		t.Run(model, func(t *testing.T) {
			device, _ := createCard(t, store.NewMemory(), model)
			conn, _ := selectedCard(t, device)
			assertYubiKeyReadFrame(t, conn, []byte{0, 0xf7, 1, 0x80}, nil, 0x6a86)
			assertYubiKeyReadFrame(t, conn, []byte{0, 0xf7, 0, 0x80, 1}, nil, 0x6700)
			assertYubiKeyReadFrame(t, conn, []byte{0, 0xf7, 0, 0xf9, 0, 0, 0}, nil, 0x6700)
			for _, cmd := range [][]byte{
				{0, 0xcb, 0x3f, 0xff, 3, 0x5c, 1, 0x7e, 0},
				{0, 0xcb, 0x3f, 0xff, 4, 0x5c, 2, 0x7f, 0x61, 0},
				{0, 0xf7, 0, 0},
				{0, 0xf7, 0, 0xff},
			} {
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				conn, _ = selectedCard(t, device)
				if got, err := conn.Transmit(cmd); len(got) != 0 || !errors.Is(err, sim.ErrUnmodeled) {
					t.Fatalf("%X = %X (%v), want ErrUnmodeled", cmd, got, err)
				}
			}
		})
	}
}

func assertYubiKey543ReadVersion(t *testing.T, conn *sim.Conn) {
	t.Helper()
	assertYubiKeyReadFrame(t, conn, []byte{0, 0xfd, 0, 0}, []byte{5, 4, 3}, 0x9000)
}

func assertYubiKeyReadFrame(t *testing.T, conn *sim.Conn, command, data []byte, sw uint16) {
	t.Helper()
	want := binary.BigEndian.AppendUint16(bytes.Clone(data), sw)
	got, err := conn.Transmit(command)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%X = %X (%v), want %X", command, got, err, want)
	}
}
