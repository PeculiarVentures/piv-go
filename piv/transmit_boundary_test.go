package piv

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"testing"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

func checkTransmitFailure(t *testing.T, err error, cause *os.PathError, wantText string, wantMarker bool) {
	t.Helper()
	if errors.Is(err, iso7816.ErrNotTransmitted) != wantMarker {
		t.Fatalf("error = %v, want frame marker %t", err, wantMarker)
	}
	var pathError *os.PathError
	if !errors.Is(err, cause) || !errors.Is(err, context.Canceled) ||
		!errors.As(err, &pathError) || pathError != cause || err.Error() != wantText {
		t.Fatalf("error = %v, want preserved cause and text %q", err, wantText)
	}
}

func TestClientExecuteNotTransmittedCoversResponseContinuation(t *testing.T) {
	cause := &os.PathError{Op: "transmit", Path: "test card", Err: context.Canceled}
	frameError := errors.Join(cause, iso7816.ErrNotTransmitted)
	for _, execute := range []struct {
		name string
		call func(*Client, *iso7816.Command) (*iso7816.Response, error)
	}{
		{name: "Execute", call: (*Client).Execute},
		{name: "ExecuteChecked", call: (*Client).ExecuteChecked},
	} {
		t.Run(execute.name, func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				failAt     int
				faultReply []byte
				wantMarker bool
			}{
				{name: "initial", failAt: 1, wantMarker: true},
				{name: "conflicting response", failAt: 1, faultReply: []byte{0x90, 0x00}},
				{name: "conflicting malformed response", failAt: 1, faultReply: []byte{0x90}},
				{name: "first GET RESPONSE", failAt: 2},
				{name: "later GET RESPONSE", failAt: 3},
			} {
				t.Run(tc.name, func(t *testing.T) {
					frames := 0
					card := &coordinatedTestCard{transmit: func(raw []byte) ([]byte, error) {
						frames++
						if frames > 1 && raw[1] != 0xC0 {
							t.Fatalf("expected GET RESPONSE, got %X", raw)
						}
						if frames == tc.failAt {
							return tc.faultReply, frameError
						}
						return []byte{0x5A, 0x61, 0x01}, nil
					}}
					resp, err := execute.call(NewClient(card), getDataCommand(ObjectCHUID))
					if resp != nil || frames != tc.failAt {
						t.Fatalf("response = %v, error = %v, frames = %d, want %d", resp, err, frames, tc.failAt)
					}
					if sw, ok := CommandResponseStatus(err); ok {
						t.Fatalf("transport error reported direct status %04X", sw)
					}
					checkTransmitFailure(t, err, cause, frameError.Error(), tc.wantMarker)
				})
			}
		})
	}
}

func TestClientChainedCommandsNotTransmittedCoversAllFragments(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cause := &os.PathError{Op: "transmit", Path: "test card", Err: context.Canceled}
	frameError := errors.Join(cause, iso7816.ErrNotTransmitted)
	for _, tc := range []struct {
		name     string
		ins      byte
		count    int
		prefix   string
		exchange func(*Client) error
	}{
		{name: "Authenticate", ins: 0x87, count: 3, prefix: "piv: authenticate: ", exchange: func(c *Client) error {
			_, err := c.Authenticate(AlgRSA2048, SlotAuthentication, make([]byte, 500))
			return err
		}},
		{name: "Sign", ins: 0x87, count: 2, prefix: "piv: sign with slot 9A: ", exchange: func(c *Client) error {
			_, err := c.Sign(AlgRSA2048, SlotAuthentication, nil, RSASignHashNone)
			return err
		}},
		{name: "PutData", ins: 0xDB, count: 3, exchange: func(c *Client) error {
			return c.PutData(ObjectCHUID, make([]byte, 500))
		}},
		{name: "ImportKey", ins: InsImportKey, count: 4, prefix: "piv: import key into slot 9A: ", exchange: func(c *Client) error {
			return c.ImportKey(SlotAuthentication, AlgRSA2048, key, PinPolicyDefault, TouchPolicyDefault)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for failAt := 1; failAt <= tc.count; failAt++ {
				frames := 0
				card := &coordinatedTestCard{transmit: func(raw []byte) ([]byte, error) {
					frames++
					wantCLA := byte(0x10)
					if frames == tc.count {
						wantCLA = 0x00
					}
					if raw[0] != wantCLA || raw[1] != tc.ins {
						t.Fatalf("frame %d = %X, want CLA %02X INS %02X", frames, raw, wantCLA, tc.ins)
					}
					if frames == failAt {
						return nil, frameError
					}
					return []byte{0x90, 0x00}, nil
				}}
				err := tc.exchange(NewClient(card))
				if frames != failAt {
					t.Fatalf("frames = %d, want %d, error = %v", frames, failAt, err)
				}
				checkTransmitFailure(t, err, cause, tc.prefix+frameError.Error(), failAt == 1)
			}
		})
	}
}

func TestClientChainedPutDataPreservesFirstProtectedFrameRejection(t *testing.T) {
	frameError := errors.Join(context.Canceled, iso7816.ErrNotTransmitted)
	frames := 0
	card := &coordinatedTestCard{transmit: func(raw []byte) ([]byte, error) {
		frames++
		if raw[0] != 0x1C || raw[1] != 0xDB {
			t.Fatalf("first physical frame = %X, want protected PUT DATA fragment", raw)
		}
		return nil, frameError
	}}
	logged := WithAPDULogger(openTestChannel(card), NewWriterAPDULogger(nil, nil))
	err := NewClient(logged).PutData(ObjectCHUID, make([]byte, 500))
	if frames != 1 || !errors.Is(err, iso7816.ErrNotTransmitted) || !errors.Is(err, context.Canceled) {
		t.Fatalf("frames = %d, error = %v, want first protected frame rejection", frames, err)
	}
}

func TestGetResponseContinuationLimit(t *testing.T) {
	for _, protected := range []bool{false, true} {
		name := "plain"
		if protected {
			name = "protected"
		}
		t.Run(name, func(t *testing.T) {
			frames := 0
			card := &coordinatedTestCard{transmit: func(raw []byte) ([]byte, error) {
				frames++
				if frames > maxResponseContinuations+1 {
					t.Fatal("GET RESPONSE loop exceeded its continuation limit")
				}
				if frames > 1 && raw[1] != 0xC0 {
					t.Fatalf("expected GET RESPONSE, got %X", raw)
				}
				return []byte{0x61, 0x00}, nil
			}}
			var transport Card = card
			if protected {
				transport = openTestChannel(card)
			}
			client := NewClient(transport)
			resp, err := client.Execute(getDataCommand(ObjectCHUID))
			if resp != nil || !errors.Is(err, errTooManyResponseContinuations) || frames != maxResponseContinuations+1 {
				t.Fatalf("response = %v, error = %v, frames = %d, want limit after %d frames", resp, err, frames, maxResponseContinuations+1)
			}
			if protected {
				if _, err := client.Execute(getDataCommand(ObjectCHUID)); !errors.Is(err, ErrSecureMessagingClosed) {
					t.Fatalf("channel remained open after a failed exchange: %v", err)
				}
			}
		})
	}
}
