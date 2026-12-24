package safenet

import (
	"testing"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type rsaFrameCounter struct{ frames int }

func (*rsaFrameCounter) Begin() error { return nil }
func (*rsaFrameCounter) End() error   { return nil }
func (*rsaFrameCounter) Close() error { return nil }

func (c *rsaFrameCounter) Transmit(raw []byte) ([]byte, error) {
	c.frames++
	if raw[0] == 0x10 {
		return []byte{0x90, 0x00}, nil
	}
	return append(iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, []byte{1})), 0x90, 0x00), nil
}

func TestRuntimeChainsRSAOnlyForFusion(t *testing.T) {
	for _, tc := range []struct {
		reader  string
		adapter adapters.Adapter
		frames  int
	}{
		{"SafeNet eToken Fusion", NewAdapter(), 2},
		{"SafeNet eToken 5300", NewAdapter(), 1},
		{"SafeNet eToken Fusion", nil, 1},
	} {
		card := new(rsaFrameCounter)
		session := adapters.NewSession(piv.NewClient(card), adapters.WithReaderName(tc.reader))
		runtime := adapters.NewRuntime(session, tc.adapter)
		if runtime.Session != session {
			t.Fatal("NewRuntime replaced the caller's session")
		}
		if _, err := session.Client.Authenticate(piv.AlgRSA3072, piv.SlotKeyManagement, make([]byte, 384)); err != nil {
			t.Fatal(err)
		}
		if card.frames != tc.frames {
			t.Errorf("%s with adapter %t: frames = %d, want %d", tc.reader, tc.adapter != nil, card.frames, tc.frames)
		}
	}
	// Sessions without a client must still bind.
	if adapters.NewRuntime(&adapters.Session{ReaderName: "SafeNet eToken Fusion"}, NewAdapter()).Session.Client != nil {
		t.Fatal("NewRuntime created a client")
	}
}
