package replay_test

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	"github.com/PeculiarVentures/piv-go/emulator/replay"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var _ piv.DirectAPDUCard = (*replay.Card)(nil)

// The selectors and statuses follow the SafeNet public-slot read fixture.
// The returned P-256 point is the standard curve generator.
const publicKeyResponse = "53 4b 7f 49 43 86 41 04 " +
	"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296 " +
	"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5 " +
	"71 01 00 fe 00 90 00"

const readSlotsTrace = "# source: synthetic public-slot read\n" +
	"APDU -> 00 cb 3f ff 05 5c 03 5f c1 05 00\nAPDU <- " + publicKeyResponse + "\n" +
	"APDU -> 00 cb 3f ff 05 5c 03 ff f3 05 00\nAPDU <- " + publicKeyResponse + "\n" +
	"APDU -> 00 cb 3f ff 05 5c 03 5f c1 0a 00\nAPDU <- 6a 80\n" +
	"APDU -> 00 cb 3f ff 05 5c 03 ff f3 0a 00\nAPDU <- 6a 80\n" +
	"APDU -> 00 cb 3f ff 05 5c 03 5f c1 0b 00\nAPDU <- 6a 80\n" +
	"APDU -> 00 cb 3f ff 05 5c 03 ff f3 0b 00\nAPDU <- 6a 80\n" +
	"APDU -> 00 cb 3f ff 05 5c 03 5f c1 01 00\nAPDU <- 6a 80\n" +
	"APDU -> 00 cb 3f ff 05 5c 03 ff f3 01 00\nAPDU <- 6a 80"

func parse(t *testing.T, text string) *replay.Script {
	t.Helper()
	script, err := replay.ParseTrace(text)
	if err != nil {
		t.Fatal(err)
	}
	return script
}

func frame(t *testing.T, data string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(data, " ", ""))
	if err != nil {
		t.Fatal("invalid test frame")
	}
	return b
}

func TestPublicSlotReplay(t *testing.T) {
	script := parse(t, readSlotsTrace)
	for i := 0; i < 2; i++ {
		card := replay.New(script)
		session := adapters.NewSession(piv.NewClient(card))
		slots := []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth}
		for _, slot := range slots {
			d, err := safenet.NewAdapter().DescribeSlot(session, slot)
			if err != nil || d.KeyError != nil || d.CertError != nil {
				t.Fatalf("cannot describe slot %s: %v", slot, err)
			}
			if d.KeyPresent || d.CertPresent || d.CertState != adapters.SlotStateAbsent {
				t.Fatalf("unexpected presence in %s", slot)
			}
			if (slot == piv.SlotAuthentication) != (d.PublicKey != nil) {
				t.Fatalf("unexpected public key in %s", slot)
			}
		}
		if err := card.Close(); err != nil {
			t.Fatal(err)
		}
		if err := card.Verify(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReplayRejectsIncorrectAndIncompleteRequests(t *testing.T) {
	script := parse(t, readSlotsTrace)
	first := frame(t, "00 cb 3f ff 05 5c 03 5f c1 05 00")
	second := frame(t, "00 cb 3f ff 05 5c 03 ff f3 05 00")
	for _, tc := range []struct {
		name         string
		cmd          []byte
		bytePosition int
	}{
		{"le", append(second[:len(second)-1:len(second)-1], 1), 11},
		{"order", first, 8},
		{"short", second[:len(second)-1], 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := replay.New(script)
			if _, err := card.Transmit(first); err != nil {
				t.Fatal(err)
			}
			res, err := card.Transmit(tc.cmd)
			if res != nil || !errors.Is(err, replay.ErrMismatch) ||
				!strings.Contains(err.Error(), fmt.Sprintf("byte %d", tc.bytePosition)) {
				t.Fatalf("unexpected comparison result: %v", err)
			}
			_, _ = card.Transmit(second)
			_ = card.Close()
			if verify := card.Verify(); verify != err {
				t.Fatalf("Verify = %v, first error = %v", verify, err)
			}
		})
	}

	short := parse(t, "APDU -> 00 84 00 00\nAPDU <- 90 00")
	done := replay.New(short)
	fresh := replay.New(short)
	challenge := frame(t, "00 84 00 00")
	res, err := done.Transmit(challenge)
	if err != nil {
		t.Fatal(err)
	}
	res[0] = 0
	extra, err := done.Transmit(challenge)
	if extra != nil || !errors.Is(err, replay.ErrMismatch) || done.Verify() != err {
		t.Fatalf("extra exchange = %v", err)
	}
	res, err = fresh.Transmit(challenge)
	if err != nil || len(res) != 2 || res[0] != 0x90 || fresh.Verify() != nil {
		t.Fatalf("fresh cursor affected: %v", err)
	}
	incomplete := replay.New(short)
	_ = incomplete.Close()
	if err := incomplete.Verify(); !errors.Is(err, replay.ErrMismatch) || !strings.Contains(err.Error(), "missing request") {
		t.Fatalf("Verify before completing trace = %v", err)
	}
}

func TestReplayLifecycle(t *testing.T) {
	const trace = "begin\nbegin\nAPDU -> 00 84 00 00\n!error not-transmitted\n" +
		"APDU -> 00 84 00 00\n!error transport\nend\nend\nreconnect\n" +
		"APDU -> 00 84 00 00\nAPDU <- 61 01\n" +
		"APDU -> 00 c0 00 00 01\nAPDU <- 01 90 00"
	script := parse(t, trace)
	card := replay.New(script)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(card.Begin())
	check(card.Begin())
	request := frame(t, "00 84 00 00")
	if res, err := card.Transmit(request); res != nil || !errors.Is(err, iso7816.ErrNotTransmitted) {
		t.Fatalf("first exchange = %v", err)
	}
	if res, err := card.Transmit(request); res != nil || errors.Is(err, iso7816.ErrNotTransmitted) || !errors.Is(err, replay.ErrTransport) {
		t.Fatalf("second exchange = %v", err)
	}
	check(card.End())
	check(card.End())
	check(card.Close())
	next, err := card.Reconnect()
	check(err)
	if next == card || !next.DirectAPDUResponses(next) || next.DirectAPDUResponses(card) || next.DirectAPDUResponses(struct{ *replay.Card }{next}) {
		t.Fatal("reconnect did not issue a distinct direct response handle")
	}
	if _, err := card.Transmit(request); !errors.Is(err, replay.ErrClosed) {
		t.Fatalf("old handle exchange = %v", err)
	}
	response, err := next.Transmit(request)
	check(err)
	if len(response) != 2 || response[0] != 0x61 {
		t.Fatal("replay consumed a continuation automatically")
	}
	_, err = next.Transmit(frame(t, "00 c0 00 00 01"))
	check(err)
	check(next.Verify())
	check(card.Verify())

	wrong := replay.New(script)
	if err := wrong.End(); !errors.Is(err, replay.ErrMismatch) || wrong.Verify() != err {
		t.Fatalf("unmatched transaction end = %v", err)
	}
}

func TestCopiedReplayHandleCannotAdvanceCursor(t *testing.T) {
	const trace = "begin\nAPDU -> 00 84 00 00\nAPDU <- 90 00\nend\nreconnect\n" +
		"APDU -> 00 84 00 00\nAPDU <- 90 00"
	card := replay.New(parse(t, trace))
	copied := *card
	request := frame(t, "00 84 00 00")
	assertClosed := func() {
		t.Helper()
		if response, err := copied.Transmit(request); response != nil || !errors.Is(err, replay.ErrClosed) || !errors.Is(err, iso7816.ErrNotTransmitted) {
			t.Fatalf("copied Transmit = %X, %v", response, err)
		}
		if err := copied.Begin(); !errors.Is(err, replay.ErrClosed) {
			t.Fatalf("copied Begin = %v", err)
		}
		if err := copied.End(); !errors.Is(err, replay.ErrClosed) {
			t.Fatalf("copied End = %v", err)
		}
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	assertClosed()
	check(card.Begin())
	_, err := card.Transmit(request)
	check(err)
	check(card.End())
	check(card.Close())
	assertClosed()
	next, err := card.Reconnect()
	check(err)
	assertClosed()
	_, err = next.Transmit(request)
	check(err)
	check(card.Verify())
}

func TestReplayMasksDiagnostics(t *testing.T) {
	response := "52 65 70 6c 61 79 53 57"
	request := "00 20 00 80 06 61 62 63 64 65 66"
	raw := "APDU -> " + request
	for _, text := range []string{
		raw,
		raw + "\n" + raw,
		"APDU <- " + response,
		raw + "\nAPDU <- " + response + "zz",
		raw + "\n!error abcdef",
		"abcdef",
	} {
		_, err := replay.ParseTrace(text)
		if !errors.Is(err, replay.ErrInvalidTrace) {
			t.Fatalf("expected parse error, got %v", err)
		}
		assertMasked(t, err, request, response)
	}
	card := replay.New(parse(t, raw+"\nAPDU <- "+response))
	_, err := card.Transmit(frame(t, "00 20 00 80 06 66 65 64 63 62 61"))
	if !errors.Is(err, replay.ErrMismatch) {
		t.Fatalf("expected comparison error, got %v", err)
	}
	assertMasked(t, err, request, response)
}

func assertMasked(t *testing.T, err error, request, response string) {
	t.Helper()
	for _, secret := range []string{request, response, "abcdef", "fedcba", "616263646566", "ZmVkY2Jh", "YWJjZGVm"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatal("diagnostic exposed trace data")
		}
	}
}
