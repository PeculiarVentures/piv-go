package piv

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

// The transcript is a real session between goodpiv, a PIV card that
// implements secure messaging and is tested against OpenSC's host, and this
// client. Its CVC was issued by goodkey-ca under a test root. Replaying it
// checks every byte this client sends against what that card accepted:
// key establishment, the KDF, the key confirmation, and the encryption and
// MAC chaining of each command and response.
type transcript struct {
	Root         string `json:"root"`
	EphemeralKey string `json:"ephemeralKey"`
	HostID       string `json:"hostID"`
	PairingCode  string `json:"pairingCode"`
	PIN          string `json:"pin"`
	GUID         string `json:"guid"`
	RecordedAt   string `json:"recordedAt"`
	Exchanges    []struct {
		Command  string `json:"command"`
		Response string `json:"response"`
	} `json:"exchanges"`
}

func loadTranscript(t *testing.T) transcript {
	t.Helper()
	raw, err := os.ReadFile("testdata/sm-goodpiv-cs27.json")
	if err != nil {
		t.Fatal(err)
	}
	var tr transcript
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatal(err)
	}
	return tr
}

// replayCard answers each command with the recorded response, and fails the
// test if a command differs from the recorded one.
type replayCard struct {
	t      *testing.T
	tr     transcript
	next   int
	tamper func(i int, resp []byte) []byte
}

func (r *replayCard) Transmit(command []byte) ([]byte, error) {
	r.t.Helper()
	if r.next >= len(r.tr.Exchanges) {
		r.t.Fatalf("command %X after the transcript ended", command)
	}
	e := r.tr.Exchanges[r.next]
	want, _ := hex.DecodeString(e.Command)
	if !bytes.Equal(command, want) {
		r.t.Fatalf("command %d\n got %X\nwant %X", r.next, command, want)
	}
	resp, _ := hex.DecodeString(e.Response)
	if r.tamper != nil {
		resp = r.tamper(r.next, resp)
	}
	r.next++
	return resp, nil
}
func (r *replayCard) Begin() error { return nil }
func (r *replayCard) End() error   { return nil }
func (r *replayCard) Close() error { return nil }

func (tr transcript) options(t *testing.T) SecureMessagingOptions {
	t.Helper()
	rootDER, _ := hex.DecodeString(tr.Root)
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	ephBytes, _ := hex.DecodeString(tr.EphemeralKey)
	eph, err := ecdh.P256().NewPrivateKey(ephBytes)
	if err != nil {
		t.Fatal(err)
	}
	hostID, _ := hex.DecodeString(tr.HostID)
	at, err := time.Parse(time.RFC3339, tr.RecordedAt)
	if err != nil {
		t.Fatal(err)
	}
	return SecureMessagingOptions{Roots: roots, CurrentTime: at, EphemeralKey: eph, HostID: hostID}
}

func TestSecureMessagingClientKeepsTransactionScope(t *testing.T) {
	tr := loadTranscript(t)
	card := &replayCard{t: t, tr: tr}
	ctx := context.Background()
	var coordinator ConnectionCoordinator
	client := NewClientWithCoordinator(card, &coordinator)
	var secure *Client
	if err := client.WithTransaction(ctx, func(scoped *Client) error {
		if err := scoped.Select(); err != nil {
			return err
		}
		var err error
		if secure, err = scoped.OpenSecureMessaging(tr.options(t)); err != nil {
			return err
		}
		if !secure.InTransaction() {
			t.Fatal("secure client lost the active scope")
		}
		if err := secure.WithTransaction(ctx, func(nested *Client) error {
			return nested.VerifyPairingCode(tr.PairingCode)
		}); err != nil {
			return err
		}
		if active, err := scoped.SecureMessagingActive(); !active || err != nil {
			t.Fatalf("plain sibling secure messaging state = %t, %v", active, err)
		}
		// Replay requires this exchange to be plain even though an active
		// protected sibling completed the previous exchange.
		card.tr.Exchanges[card.next].Command = "00fd0000"
		card.tr.Exchanges[card.next].Response = "0402089000"
		_, err = scoped.ExecuteSingle(&iso7816.Command{Ins: 0xFD, Le: -1})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if secure.InTransaction() {
		t.Fatal("secure client still active after the transaction")
	}
	if err := secure.VerifyPIN(tr.PIN); !errors.Is(err, errTransactionEnded) {
		t.Fatalf("expired secure client accepted APDU: %v", err)
	}
}

func TestSecureMessagingNotTransmittedCoversEntireCommand(t *testing.T) {
	cause := &os.PathError{Op: "transmit", Path: "test card", Err: context.Canceled}
	frameError := errors.Join(cause, iso7816.ErrNotTransmitted)
	for _, tc := range []struct {
		name       string
		data       []byte
		firstReply []byte
		faultReply []byte
		buffered   bool
		logged     bool
		wantMarker bool
		wantFrames int
	}{
		{name: "first protected frame", wantMarker: true, wantFrames: 1},
		{name: "first protected fragment", data: bytes.Repeat([]byte{1}, 250), wantMarker: true, wantFrames: 1},
		{name: "locally buffered command before first protected frame", buffered: true, wantMarker: true, wantFrames: 1},
		{name: "later protected fragment", data: bytes.Repeat([]byte{1}, 250), firstReply: []byte{0x90, 0x00}, wantFrames: 2},
		{name: "protected response continuation", firstReply: []byte{0x61, 0x01}, wantFrames: 2},
		{name: "conflicting response and rejection", faultReply: []byte{0x90, 0x00}, wantFrames: 1},
		{name: "logging wrapper over conflicting response and rejection", faultReply: []byte{0x90, 0x00}, logged: true, wantFrames: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frames := 0
			var card Card = &coordinatedTestCard{transmit: func([]byte) ([]byte, error) {
				frames++
				if frames == 1 && tc.firstReply != nil {
					return tc.firstReply, nil
				}
				return tc.faultReply, frameError
			}}
			if tc.logged {
				card = WithAPDULogger(card, NewWriterAPDULogger(nil, nil))
			}
			channel := openTestChannel(card)
			client := NewClient(WithAPDULogger(channel, NewWriterAPDULogger(nil, nil)))
			if tc.buffered {
				if _, err := client.ExecuteChecked(&iso7816.Command{Cla: 0x10, Ins: 0xDB, Data: []byte{1}, Le: -1}); err != nil || frames != 0 {
					t.Fatalf("local acknowledgment had transport activity: error = %v, frames = %d", err, frames)
				}
			}
			_, err := client.ExecuteChecked(&iso7816.Command{Ins: 0xDB, Data: tc.data, Le: 256})
			if frames != tc.wantFrames || errors.Is(err, iso7816.ErrNotTransmitted) != tc.wantMarker {
				t.Fatalf("frames = %d, error = %v, want %d frames and marker %t", frames, err, tc.wantFrames, tc.wantMarker)
			}
			var pathError *os.PathError
			if !errors.Is(err, cause) || !errors.Is(err, context.Canceled) || !errors.As(err, &pathError) || pathError != cause || err.Error() != frameError.Error() {
				t.Fatalf("lost original cause: %v", err)
			}
			if _, err := client.Execute(&iso7816.Command{Ins: 0xDB, Le: 256}); !errors.Is(err, ErrSecureMessagingClosed) {
				t.Fatalf("channel remained open after failed command: %v", err)
			}
		})
	}
}

func TestTransactionSelectKeepsPreviouslyOpenedSecureMessaging(t *testing.T) {
	for _, tc := range []struct {
		name   string
		logged bool
	}{{"legacy client", false}, {"logged legacy client", true}} {
		t.Run(tc.name, func(t *testing.T) {
			tr := loadTranscript(t)
			card := &replayCard{t: t, tr: tr}
			ctx := context.Background()
			var coordinator ConnectionCoordinator
			if err := NewClientWithCoordinator(card, &coordinator).Select(); err != nil {
				t.Fatal(err)
			}
			var channel *SecureChannel
			if err := coordinator.WithExclusive(ctx, func() (err error) {
				channel, err = OpenSecureMessaging(card, tr.options(t))
				return err
			}); err != nil {
				t.Fatal(err)
			}
			var transport Card = channel
			if tc.logged {
				transport = WithAPDULogger(transport, NewWriterAPDULogger(nil, nil))
			}
			client := NewClientWithCoordinator(transport, &coordinator)
			err := client.WithTransaction(ctx, func(scoped *Client) error {
				if err := scoped.SelectForTransaction(); err != nil {
					return err
				}
				return scoped.VerifyPairingCode(tr.PairingCode)
			})
			if err != nil {
				t.Fatalf("managed transaction on legacy SM client: %v", err)
			}
			if err := client.Select(); err == nil || !strings.Contains(err.Error(), "SELECT ends secure messaging") {
				t.Fatalf("explicit SELECT behavior changed: %v", err)
			}
			if err := coordinator.WithExclusive(ctx, channel.Close); err != nil {
				t.Fatal(err)
			}
			err = client.WithTransaction(ctx, (*Client).SelectForTransaction)
			if !errors.Is(err, ErrSecureMessagingClosed) {
				t.Fatalf("closed secure channel was accepted: %v", err)
			}
		})
	}
}

func TestSecureMessagingReplaysAgainstGoodpiv(t *testing.T) {
	tr := loadTranscript(t)
	card := &replayCard{t: t, tr: tr}
	if err := NewClient(card).Select(); err != nil {
		t.Fatal(err)
	}
	ch, err := OpenSecureMessaging(card, tr.options(t))
	if err != nil {
		t.Fatalf("OpenSecureMessaging: %v", err)
	}
	if hex.EncodeToString(ch.GUID()) != tr.GUID || ch.CipherSuite() != SMCipherSuite2 {
		t.Fatalf("session GUID %X, suite %02X", ch.GUID(), ch.CipherSuite())
	}
	sm := NewClient(ch)
	if err := sm.VerifyPairingCode(tr.PairingCode); err != nil {
		t.Fatalf("pairing code: %v", err)
	}
	if err := sm.VerifyPIN(tr.PIN); err != nil {
		t.Fatalf("PIN: %v", err)
	}
	guid, _ := hex.DecodeString(tr.GUID)
	if chuid, err := sm.GetData(0x5FC102); err != nil || !bytes.Contains(chuid, guid) {
		t.Fatalf("CHUID: %X, %v", chuid, err)
	}
	if signer, err := sm.GetData(0x5FC122); err != nil || !bytes.Contains(signer, ch.ContentSigner().Raw) {
		t.Fatalf("5FC122 over secure messaging: %v", err)
	}
	// A long command goes as chained protected blocks (CLA 1C), and a long
	// answer comes back through GET RESPONSE.
	if err := sm.AuthenticateManagementKeyWithAlgorithm(0x0A, []byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}); err != nil {
		t.Fatalf("management key: %v", err)
	}
	big := bytes.Repeat([]byte("goodkey "), 120)
	if err := sm.PutData(0x5FC10D, iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x70, big))); err != nil {
		t.Fatalf("960-byte PUT DATA: %v", err)
	}
	if got, err := sm.GetData(0x5FC10D); err != nil || !bytes.Contains(got, big) {
		t.Fatalf("reading it back: %v", err)
	}
	chained := 0
	for _, e := range tr.Exchanges {
		if strings.HasPrefix(e.Command, "1cdb3fff") {
			chained++
		}
	}
	if chained < 3 {
		t.Fatalf("%d chained protected blocks in the transcript", chained)
	}
	// The wrong PIN's status word comes back through the MAC-protected 99.
	if err := sm.VerifyPIN("654321"); err == nil || !strings.Contains(err.Error(), "retries") {
		t.Fatalf("wrong PIN = %v", err)
	}
	if card.next != len(tr.Exchanges) {
		t.Fatalf("replayed %d of %d exchanges", card.next, len(tr.Exchanges))
	}
}

func TestSecureMessagingRefusesAnUntrustedCard(t *testing.T) {
	tr := loadTranscript(t)
	opts := tr.options(t)
	opts.Roots = x509.NewCertPool()
	card := &replayCard{t: t, tr: tr}
	_ = NewClient(card).Select()
	if _, err := OpenSecureMessaging(card, opts); err == nil || !strings.Contains(err.Error(), "content signing certificate") {
		t.Fatalf("OpenSecureMessaging with no trusted root = %v", err)
	}

	opts.Roots = nil
	if _, err := OpenSecureMessaging(&replayCard{t: t, tr: tr, next: 1}, opts); err == nil || !strings.Contains(err.Error(), "Roots") {
		t.Fatalf("OpenSecureMessaging without roots = %v", err)
	}
}

func TestSecureMessagingRefusesAForgedCard(t *testing.T) {
	tr := loadTranscript(t)
	for _, tc := range []struct {
		name   string
		at     int // exchange whose response is changed
		change func([]byte) []byte
		want   string
	}{
		{"a changed CVC", 3, func(r []byte) []byte {
			// The last bytes before 9000 are the CVC's signature.
			r[len(r)-4] ^= 1
			return r
		}, "signature"},
		{"a changed key confirmation", 3, func(r []byte) []byte {
			r[30] ^= 1
			return r
		}, "cryptogram"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &replayCard{t: t, tr: tr, next: 1, tamper: func(i int, r []byte) []byte {
				if i == tc.at {
					return tc.change(r)
				}
				return r
			}}
			if _, err := OpenSecureMessaging(card, tr.options(t)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("OpenSecureMessaging = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestSecureMessagingEndsOnABadResponseMAC(t *testing.T) {
	tr := loadTranscript(t)
	card := &replayCard{t: t, tr: tr, next: 1, tamper: func(i int, r []byte) []byte {
		if i == 4 { // the pairing code's response
			r[len(r)-3] ^= 1
		}
		return r
	}}
	ch, err := OpenSecureMessaging(card, tr.options(t))
	if err != nil {
		t.Fatal(err)
	}
	sm := NewClient(ch)
	if err := sm.VerifyPairingCode(tr.PairingCode); err == nil || !strings.Contains(err.Error(), "MAC") {
		t.Fatalf("a response with a bad MAC = %v", err)
	}
	if _, err := ch.Transmit([]byte{0x00, 0x20, 0x00, 0x80}); !errors.Is(err, ErrSecureMessagingClosed) {
		t.Fatalf("a command after a bad MAC = %v", err)
	}
}

func TestSecureMessagingCommandLimits(t *testing.T) {
	ch := &SecureChannel{open: true}
	if _, err := ch.Transmit([]byte{0x00, 0xA4, 0x04, 0x00, 0x01, 0xA0}); err == nil {
		t.Error("SELECT was sent under secure messaging")
	}
	// A block the caller chains is held and protected with the rest.
	if resp, err := ch.Transmit([]byte{0x10, 0xDB, 0x3F, 0xFF, 0x01, 0x00}); err != nil || !bytes.Equal(resp, []byte{0x90, 0x00}) || len(ch.chained) != 1 {
		t.Errorf("a chained block = %X, %v; held %X", resp, err, ch.chained)
	}
	if err := NewClient(ch).VerifyPairingCode("1234"); err == nil {
		t.Error("a 4-digit pairing code was sent")
	}
	if _, err := OpenSecureMessaging(nil, SecureMessagingOptions{CipherSuite: 0x11, InsecureSkipSignerVerification: true}); err == nil {
		t.Error("an unknown cipher suite was accepted")
	}
}
