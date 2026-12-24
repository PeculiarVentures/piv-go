package piv

import (
	"bytes"
	"context"
	"testing"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

type authenticateRecorder struct{ frames [][]byte }

func (*authenticateRecorder) Begin() error { return nil }
func (*authenticateRecorder) End() error   { return nil }
func (*authenticateRecorder) Close() error { return nil }

func (r *authenticateRecorder) Transmit(raw []byte) ([]byte, error) {
	r.frames = append(r.frames, bytes.Clone(raw))
	if raw[0] == 0x10 {
		return []byte{0x90, 0x00}, nil
	}
	return append(iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, []byte{1})), 0x90, 0x00), nil
}

func TestRSACommandChainingFramesLargeRSA(t *testing.T) {
	for _, tc := range []struct {
		name            string
		algorithm       byte
		width           int
		chained         bool
		frames, trailer int
	}{
		{"RSA-3072 default", AlgRSA3072, 384, false, 1, 394},
		{"RSA-3072 chained", AlgRSA3072, 384, true, 2, 178},
		{"RSA-4096 chained", AlgRSA4096, 512, true, 3, 522 - 2*216},
		{"RSA-2048 default", AlgRSA2048, 256, false, 2, 266 - 216},
		{"P-256 chained client", AlgECCP256, 32, true, 1, 38},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := new(authenticateRecorder)
			client := NewClient(card)
			if tc.chained {
				client = client.WithRSACommandChaining()
			}
			challenge := bytes.Repeat([]byte{0x5A}, tc.width)
			// The setting must survive the scoped transaction client.
			err := client.WithTransaction(context.Background(), func(scoped *Client) error {
				_, err := scoped.Authenticate(tc.algorithm, SlotSignature, challenge)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(card.frames) != tc.frames {
				t.Fatalf("frames = %d, want %d", len(card.frames), tc.frames)
			}
			var data []byte
			for i, raw := range card.frames {
				cmd, err := iso7816.ParseCommand(raw)
				if err != nil {
					t.Fatal(err)
				}
				last := i == len(card.frames)-1
				if last != (cmd.Cla == 0) || last && len(cmd.Data) != tc.trailer || !last && len(cmd.Data) != 216 {
					t.Fatalf("frame %d: CLA=%02X Lc=%d", i, cmd.Cla, len(cmd.Data))
				}
				data = append(data, cmd.Data...)
			}
			want := iso7816.EncodeTLV(0x7C, append([]byte{0x82, 0}, iso7816.EncodeTLV(0x81, challenge)...))
			if !bytes.Equal(data, want) {
				t.Fatal("reassembled template differs")
			}
		})
	}
	card := new(authenticateRecorder)
	client := NewClient(card)
	_ = client.WithRSACommandChaining()
	if _, err := client.Sign(AlgRSA3072, SlotSignature, make([]byte, 32), RSASignHashSHA256); err != nil || len(card.frames) != 1 {
		t.Fatalf("original client changed: frames = %d, error = %v", len(card.frames), err)
	}
	if _, err := client.WithRSACommandChaining().Sign(AlgRSA3072, SlotSignature, make([]byte, 32), RSASignHashSHA256); err != nil || len(card.frames) != 3 {
		t.Fatalf("chained Sign: frames = %d, error = %v", len(card.frames), err)
	}
}
