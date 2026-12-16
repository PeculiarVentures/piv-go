package sim_test

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const yubiKey574Image = "yubikey5c-nfc-5-7-4-crypto@1"

var selectYubiKeyManagement = &iso7816.Command{
	Ins: 0xa4, P1: 0x04, Le: 256, Data: []byte{0xa0, 0, 0, 5, 0x27, 0x47, 0x11, 0x17},
}

func TestYubiKey574DeviceIdentity(t *testing.T) {
	repo := store.NewMemory()
	const id = "yk574-identity"
	device, _ := createTestCard(t, repo, yubiKey574Image, id)
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	device = reopenTestCard(t, repo, id)
	cardInfo := device.Info()
	if cardInfo.ProfileID != "yubikey5c-nfc-5-7-4@1" || !strings.HasPrefix(cardInfo.ReaderName, "YubiKey 5C NFC (emulated) [") {
		t.Fatalf("profile and reader identity = %q, %q", cardInfo.ProfileID, cardInfo.ReaderName)
	}
	client, rt, _ := selectTestCard(t, device)
	adapter := rt.Adapter.(*yubikey.Adapter)
	if version, err := adapter.PIVVersion(rt.Session); err != nil || version != "5.7.4" {
		t.Fatalf("PIV version = %q (%v)", version, err)
	}
	if version, err := adapter.OTPStatusVersion(rt.Session); err != nil || version != "5.7.4" {
		t.Fatalf("OTP version = %q (%v)", version, err)
	}
	identity, err := adapters.ReadTokenIdentity(rt)
	if err != nil || identity.SerialError != nil || len(identity.SerialNumber) != 4 {
		t.Fatalf("PIV identity = %+v (%v)", identity, err)
	}
	pivSerial := binary.BigEndian.Uint32(identity.SerialNumber)
	for _, reference := range []piv.PINType{piv.PINTypeCard, piv.PINTypePUK} {
		status, err := admin.ReadPINStatus(rt, reference)
		if err != nil || status.Verified || status.Blocked || status.DefaultState != piv.DefaultFactory || status.MaxRetries != 3 || status.RetriesLeft != 3 {
			t.Fatalf("PIN reference %v metadata = %+v (%v)", reference, status, err)
		}
	}
	if status, err := adapter.ManagementKeyStatus(rt.Session); err != nil || status.Algorithm != piv.AlgAES192 || status.DefaultState != piv.DefaultFactory {
		t.Fatalf("management key metadata = %+v (%v)", status, err)
	}
	assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: 0x96, Le: -1}, iso7816.SwReferencedDataNotFound)

	selected := assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
	var pages [][]byte
	for _, page := range []byte{0, 1} {
		data := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0x1d, P1: page, Le: -1}, iso7816.SwSuccess)
		if len(data) == 0 || int(data[0]) != len(data)-1 {
			t.Fatalf("READ CONFIG page %d: invalid length prefix in %X", page, data)
		}
		pages = append(pages, data[1:])
		tags, err := iso7816.ParseAllTLV(data[1:])
		if err != nil {
			t.Fatal(err)
		}
		more := iso7816.FindTag(tags, 0x10)
		if page == 0 && (more == nil || !bytes.Equal(more.Value, []byte{1})) || page == 1 && more != nil {
			t.Fatalf("READ CONFIG page %d: unexpected more-data TLV %v", page, more)
		}
		for _, tag := range []uint{0x14, 0x15} {
			mask := iso7816.FindTag(tags, tag)
			if page == 0 && mask != nil || page == 1 && (mask == nil || !bytes.Equal(mask.Value, []byte{0, 0})) {
				t.Fatalf("READ CONFIG page %d: unexpected FIPS tag %02X: %v", page, tag, mask)
			}
		}
	}
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	info, err := yubikey.ParseDeviceInfo(pages, selected)
	if err != nil || info.FirmwareError != nil || info.ModelError != nil || len(info.FieldErrors) != 0 ||
		info.FirmwareVersion != "5.7.4" || info.FirmwareSource != yubikey.DeviceFirmwareVersionTag ||
		info.Model() != "YubiKey 5C NFC" || !info.HasFormFactor || info.FormFactor != 0x03 ||
		!info.HasSerial || info.Serial != pivSerial || info.Serial != cardInfo.Serial ||
		info.USBSupported != 0x033f || info.USBEnabled != 0x033f || info.NFCSupported != 0x033f || info.NFCEnabled != 0x033f {
		t.Fatalf("5.7.4 Management identity = %+v (%v)", info, err)
	}
}

func TestYubiKey573ManagementConfigRemainsSinglePage(t *testing.T) {
	device, _ := createTestCard(t, store.NewMemory(), yubiKey573SigningImage, "yk573-single-page")
	client, _, _ := selectTestCard(t, device)
	assertLifecycleStatus(t, client, selectYubiKeyManagement, iso7816.SwSuccess)
	data := assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0x1d, Le: -1}, iso7816.SwSuccess)
	want := binary.BigEndian.AppendUint32([]byte{30, 0x01, 2, 0, 0x10, 0x02, 4}, device.Info().Serial)
	want = append(want, 0x03, 2, 0, 0x10, 0x04, 1, 0x03, 0x05, 3, 5, 7, 3, 0x0d, 2, 0, 0x10, 0x0e, 2, 0, 0x10)
	if !bytes.Equal(data, want) {
		t.Fatalf("5.7.3 READ CONFIG = %X, want %X", data, want)
	}
}

func TestYubiKey574RetiredSlotLifecycle(t *testing.T) {
	const slot piv.Slot = 0x95
	for _, tc := range []struct {
		name       string
		algorithm  byte
		generation []yubiKey574Response
		metadata   []yubiKey574Response
	}{
		{"rsa3072", piv.AlgRSA3072, []yubiKey574Response{{256, 256, 0x618e}, {142, 142, 0x9000}},
			[]yubiKey574Response{{-1, 256, 0x6197}, {151, 151, 0x9000}}},
		{"rsa4096", piv.AlgRSA4096, []yubiKey574Response{{256, 256, 0x6100}, {256, 256, 0x610e}, {14, 14, 0x9000}},
			[]yubiKey574Response{{-1, 256, 0x6100}, {256, 256, 0x6117}, {23, 23, 0x9000}}},
		{"ed25519", piv.AlgEd25519, []yubiKey574Response{{256, 37, 0x9000}}, []yubiKey574Response{{-1, 46, 0x9000}}},
		{"x25519", piv.AlgX25519, []yubiKey574Response{{256, 37, 0x9000}}, []yubiKey574Response{{-1, 46, 0x9000}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			device, kit := createTestCard(t, store.NewMemory(), yubiKey574Image, "yk574-lifecycle")
			_, rt, conn := selectTestCard(t, device)
			trace := &yubiKey574Trace{t: t}
			client := piv.NewClient(piv.WithAPDULogger(conn, trace))
			rt.Session.Client = client
			adapters.WithManagementCredentials(0, kit.MGM())(rt.Session)
			adapter := rt.Adapter.(*yubikey.Adapter)

			key, err := adapter.GenerateKey(rt.Session, slot, tc.algorithm, piv.PinPolicyDefault, piv.TouchPolicyDefault)
			if err != nil {
				t.Fatal(err)
			}
			if algorithm, err := piv.PublicKeyAlgorithm(key); err != nil || algorithm != tc.algorithm {
				t.Fatalf("generated algorithm = %02X (%v), want %02X", algorithm, err, tc.algorithm)
			}
			generate := trace.index(t, [4]byte{0, 0x47, 0, byte(slot)})
			authenticate := [4]byte{0, 0x87, piv.AlgAES192, 0x9b}
			challenge := trace.index(t, authenticate)
			if challenge+1 >= generate || trace.frames[challenge] != (yubiKey574Frame{authenticate, 4, yubiKey574Response{256, 20, 0x9000}}) ||
				trace.frames[challenge+1] != (yubiKey574Frame{authenticate, 20, yubiKey574Response{256, 0, 0x9000}}) {
				t.Fatalf("expected successful AES-192 authentication before GENERATE: %+v", trace.frames)
			}
			if tc.algorithm == piv.AlgX25519 {
				page := trace.index(t, [4]byte{0, 0x1d, 0, 0})
				if page == 0 || page+2 >= challenge ||
					trace.frames[page-1].header != [4]byte{0, 0xa4, 4, 0} || trace.frames[page-1].lc != 8 ||
					trace.frames[page].lc != 0 || trace.frames[page].le != -1 || trace.frames[page].status != 0x9000 ||
					trace.frames[page+1].header != [4]byte{0, 0x1d, 1, 0} || trace.frames[page+1].lc != 0 || trace.frames[page+1].le != -1 || trace.frames[page+1].status != 0x9000 ||
					trace.frames[page+2].header != [4]byte{0, 0xa4, 4, 0} || trace.frames[page+2].lc != 11 {
					t.Fatalf("X25519 FIPS preflight did not read both Management pages and restore PIV: %+v", trace.frames)
				}
			}
			trace.checkResponse(t, generate, [4]byte{0, 0x47, 0, byte(slot)}, 5, tc.generation)
			trace.checkResponse(t, generate+len(tc.generation), [4]byte{0, 0xf7, 0, byte(slot)}, 0, tc.metadata)

			view, err := adapter.DescribeSlot(rt.Session, slot)
			if err != nil || view.KeyState != adapters.SlotStatePresent ||
				view.PublicKeySource != adapters.PublicKeySourceMetadata || view.PublicKeyError != nil ||
				!piv.PublicKeysEqual(view.PublicKey, key) || view.Metadata == nil || view.Metadata.PINPolicy != adapters.PINPolicyOnce ||
				view.Metadata.TouchPolicy != adapters.TouchPolicyNever ||
				!bytes.Equal(view.Metadata.VendorFields["yubikey/generated"], []byte{1}) {
				t.Fatalf("generated slot metadata = %+v (%v)", view, err)
			}

			trace.frames = nil
			result, err := adapter.DeleteKeyWithResult(rt.Session, slot)
			if err != nil || result.Outcome != adapters.KeyDeletionPhysical {
				t.Fatalf("SDK native deletion = %+v (%v)", result, err)
			}
			deleteAt := trace.index(t, [4]byte{0, 0xf6, 0xff, byte(slot)})
			trace.checkResponse(t, deleteAt, [4]byte{0, 0xf6, 0xff, byte(slot)}, 0, []yubiKey574Response{{-1, 0, 0x9000}})
			assertLifecycleStatus(t, client, &iso7816.Command{Ins: 0xf7, P2: byte(slot), Le: -1}, iso7816.SwReferencedDataNotFound)
			if _, err := client.ReadCertificate(slot); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("read deleted slot certificate: %v", err)
			}
			tag, err := yubikey.PublicKeyObjectID(slot)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.GetData(tag); !iso7816.IsStatus(err, iso7816.SwFileNotFound) {
				t.Fatalf("read deleted slot standalone public key: %v", err)
			}
		})
	}
}

// Keep only the command and response shape used to compare against the
// redacted hardware trace.
type yubiKey574Response struct {
	le, length int
	status     uint16
}

type yubiKey574Frame struct {
	header [4]byte
	lc     int
	yubiKey574Response
}

type yubiKey574Trace struct {
	t      *testing.T
	frames []yubiKey574Frame
	last   yubiKey574Frame
}

func (trace *yubiKey574Trace) LogAPDU(event piv.APDUEvent) {
	trace.t.Helper()
	if event.Direction == "->" {
		command, err := iso7816.ParseCommand(event.Payload)
		if err != nil {
			trace.t.Fatal(err)
		}
		trace.last = yubiKey574Frame{
			header:             [4]byte{command.Cla, command.Ins, command.P1, command.P2},
			lc:                 len(command.Data),
			yubiKey574Response: yubiKey574Response{le: command.Le},
		}
		return
	}
	response, err := iso7816.ParseResponse(event.Payload)
	if err != nil {
		trace.t.Fatal(err)
	}
	trace.last.status = response.StatusWord()
	trace.last.length = len(response.Data)
	trace.frames = append(trace.frames, trace.last)
}

func (trace *yubiKey574Trace) index(t *testing.T, header [4]byte) int {
	t.Helper()
	index := slices.IndexFunc(trace.frames, func(f yubiKey574Frame) bool { return f.header == header })
	if index < 0 {
		t.Fatalf("missing command %X in %+v", header, trace.frames)
	}
	return index
}

func (trace *yubiKey574Trace) checkResponse(t *testing.T, start int, header [4]byte, lc int, response []yubiKey574Response) {
	t.Helper()
	want := []yubiKey574Frame{{header, lc, response[0]}}
	for _, fragment := range response[1:] {
		want = append(want, yubiKey574Frame{[4]byte{0, 0xc0, 0, 0}, 0, fragment})
	}
	end := start + len(want)
	if end > len(trace.frames) || !slices.Equal(trace.frames[start:end], want) ||
		end < len(trace.frames) && trace.frames[end].header == [4]byte{0, 0xc0, 0, 0} {
		t.Fatalf("response for %X = %+v, want %+v", header, trace.frames[start:], want)
	}
}
