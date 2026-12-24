package sim_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func createCard(t *testing.T, repo store.Repository, imageID string) (*sim.Device, *sim.Credentials) {
	t.Helper()
	return createCardFromSpec(t, repo, "card", testImage(t, imageID))
}

func createCardFromSpec(t *testing.T, repo store.Repository, id string, image catalog.ImageSpec) (*sim.Device, *sim.Credentials) {
	t.Helper()
	kit, err := sim.FactoryCredentials(image)
	if err != nil {
		t.Fatal(err)
	}
	device, err := sim.Create(t.Context(), repo, id, image, kit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Error(err)
		}
	})
	return device, kit
}

func selectedCard(t *testing.T, device *sim.Device) (*sim.Conn, *piv.Client) {
	t.Helper()
	conn, err := device.Connect()
	if err != nil {
		t.Fatal(err)
	}
	client := piv.NewClient(conn)
	if device.Info().ProfileID == profile.FusionID {
		// The Fusion adapter configures this through adapters.NewRuntime.
		client = client.WithRSACommandChaining()
	}
	if err := client.Select(); err != nil {
		t.Fatal(err)
	}
	return conn, client
}

func TestFaultedPINPublication(t *testing.T) {
	for _, tc := range []struct {
		name     string
		point    sim.FaultPoint
		publish  bool
		saved    bool
		usable   bool
		expected error
		notSent  bool
	}{
		{"rejected", sim.FaultRejectBefore, false, false, true, sim.ErrTransport, true},
		{"aborted", sim.FaultAbortBeforeCommit, false, false, false, sim.ErrTransport, false},
		{"response-lost", sim.FaultDropAfterCommit, false, true, false, sim.ErrTransport, false},
		{"unknown-old", sim.FaultCommitUnknown, false, false, false, store.ErrCommitUnknown, false},
		{"unknown-new", sim.FaultCommitUnknown, true, true, false, store.ErrCommitUnknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := store.NewMemory()
			d, _ := createCard(t, repo, "neo-public@1")
			conn, client := selectedCard(t, d)
			if err := d.InjectFault(sim.Fault{Class: sim.CommandVerify, Point: tc.point, Occurrence: 1, CommitNew: tc.publish}); err != nil {
				t.Fatal(err)
			}
			err := client.VerifyPIN("999999")
			if !errors.Is(err, tc.expected) || errors.Is(err, iso7816.ErrNotTransmitted) != tc.notSent {
				t.Fatalf("verify returned %v", err)
			}
			_, err = conn.Transmit([]byte{0, 0x20, 0, 0x80})
			if tc.usable != (err == nil) {
				t.Fatalf("connection usability: %v", err)
			}
			if tc.point == sim.FaultCommitUnknown {
				if _, err := d.Connect(); !errors.Is(err, store.ErrCommitUnknown) {
					t.Fatalf("connect after uncertain commit: %v", err)
				}
			} else if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			d2, err := sim.Open(t.Context(), repo, "card")
			if err != nil {
				t.Fatal(err)
			}
			defer d2.Close()
			wantRevision, wantLeft := uint64(1), 3
			if tc.saved {
				wantRevision, wantLeft = 2, 2
			}
			info := d2.Info()
			if info.Revision != wantRevision || info.Counters["pin"].Left != wantLeft {
				t.Fatalf("persisted revision/counter are %d/%d", info.Revision, info.Counters["pin"].Left)
			}
			if err := d.Problems(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestConnectionLifecycle(t *testing.T) {
	repo := store.NewMemory()
	d, kit := createCard(t, repo, "neo-public@1")
	h, err := sim.NewHost(d)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	conn, client := selectedCard(t, d)
	name := d.Info().ReaderName
	if _, err := h.Connect(name); !errors.Is(err, sim.ErrBusy) {
		t.Fatalf("second connect: %v", err)
	}
	status, err := h.Status(name)
	if err != nil || status.ReaderID != d.Info().ReaderID || !bytes.Equal(status.ATR, d.Info().ATR) {
		t.Fatalf("status while connected: %+v, %v", status, err)
	}
	if err := client.VerifyPIN(kit.PIN()); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	carry, err := h.Connect(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	readState := []byte{0, 0x20, 0, 0x80}
	if response, err := carry.Transmit(readState); err != nil || !bytes.Equal(response, []byte{0x90, 0}) {
		t.Fatalf("carried authorization: %X, %v", response, err)
	}
	if err := carry.End(); !errors.Is(err, sim.ErrNoTransaction) {
		t.Fatalf("end without transaction: %v", err)
	}
	for range 2 {
		if err := carry.Begin(); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.InjectFault(sim.Fault{Point: sim.FaultEndFails, Occurrence: 1}); err != nil {
		t.Fatal(err)
	}
	if err := carry.End(); !errors.Is(err, sim.ErrTransport) {
		t.Fatalf("faulted end: %v", err)
	}
	if err := carry.Begin(); !errors.Is(err, sim.ErrUnusable) {
		t.Fatalf("begin after fault: %v", err)
	}
	if err := carry.End(); err != nil {
		t.Fatalf("unwind nested transaction: %v", err)
	}
	if err := d.Reinsert(); err != nil {
		t.Fatal(err)
	}
	if _, err := carry.Transmit(readState); !errors.Is(err, sim.ErrRemoved) || !errors.Is(err, iso7816.ErrNotTransmitted) {
		t.Fatalf("old connection after reinsert: %v", err)
	}
	fresh, _ := selectedCard(t, d)
	if response, err := fresh.Transmit(readState); err != nil || !bytes.Equal(response, []byte{0x63, 0xC3}) {
		t.Fatalf("new session status: %X, %v", response, err)
	}
	if err := d.RestoreImage(); !errors.Is(err, sim.ErrBusy) {
		t.Fatalf("restore during connection: %v", err)
	}
	if err := d.Problems(); err != nil {
		t.Fatal(err)
	}
}

type pausingRepository struct {
	store.Repository
	started chan struct{}
	resume  chan struct{}
}

func (p pausingRepository) Create(ctx context.Context, id string, data []byte) (store.Lease, store.Publication, error) {
	lease, publication, err := p.Repository.Create(ctx, id, data)
	if err != nil {
		return nil, publication, err
	}
	return pausingLease{Lease: lease, started: p.started, resume: p.resume}, publication, nil
}

type pausingLease struct {
	store.Lease
	started chan struct{}
	resume  chan struct{}
}

func (l pausingLease) Commit(revision uint64, data []byte) (uint64, store.Publication, error) {
	close(l.started)
	<-l.resume
	return l.Lease.Commit(revision, data)
}

func TestCloseAndCancelWhileAnExchangePublishes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := pausingRepository{Repository: store.NewMemory(), started: make(chan struct{}), resume: make(chan struct{})}
		d, _ := createCard(t, repo, "neo-public@1")
		conn, client := selectedCard(t, d)
		transmit := make(chan error, 1)
		go func() { transmit <- client.VerifyPIN("999999") }()
		<-repo.started

		ctx, cancel := context.WithCancel(t.Context())
		begin := make(chan error, 1)
		go func() { begin <- conn.BeginContext(ctx) }()
		synctest.Wait()
		cancel()
		if err := <-begin; !errors.Is(err, context.Canceled) {
			t.Errorf("begin while committing: %v", err)
		}

		done := make(chan error, 1)
		go func() { done <- d.Close() }()
		synctest.Wait()
		select {
		case err := <-done:
			close(repo.resume)
			t.Fatalf("device closed before commit finished: %v", err)
		default:
		}
		close(repo.resume)
		if err := <-transmit; !errors.Is(err, iso7816.StatusError(0x63C2)) {
			t.Errorf("verify after publication: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		reopened, err := sim.Open(t.Context(), repo, "card")
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		if info := reopened.Info(); info.Revision != 2 || info.Counters["pin"].Left != 2 {
			t.Fatalf("mutation was lost: %+v", info)
		}
	})
}

func TestChainedWriteAndContinuation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		class     sim.CommandClass
		point     sim.FaultPoint
		outcome   piv.Outcome
		published bool
	}{
		{"reject-first", sim.CommandPutData, sim.FaultRejectBefore, piv.NotSent, false},
		{"reject-last", sim.CommandPutDataFinal, sim.FaultRejectBefore, piv.Unknown, false},
		{"drop-last", sim.CommandPutDataFinal, sim.FaultDropAfterCommit, piv.Unknown, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := store.NewMemory()
			d, kit := createCardFromSpec(t, repo, "card", populatedFusionImage(t))
			_, client := selectedCard(t, d)
			const object = 0x5FC102
			old, err := client.GetData(object)
			if err != nil {
				t.Fatal(err)
			}
			next := iso7816.EncodeTLV(0x53, bytes.Repeat([]byte{0xA5}, 700))
			if err := client.AuthenticateManagementKey(kit.MGM()); err != nil {
				t.Fatal(err)
			}
			if err := d.InjectFault(sim.Fault{Class: tc.class, Point: tc.point, Occurrence: 1}); err != nil {
				t.Fatal(err)
			}
			err = client.PutData(object, next)
			var op *piv.OperationError
			if !errors.As(err, &op) || op.Outcome != tc.outcome {
				t.Fatalf("write outcome: %v", err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			d, err = sim.Open(t.Context(), repo, "card")
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			conn, client := selectedCard(t, d)
			want := old
			if tc.published {
				want = next
				if err := d.InjectFault(sim.Fault{Class: sim.CommandGetResponse, Point: sim.FaultRejectBefore, Occurrence: 1}); err != nil {
					t.Fatal(err)
				}
				if _, err := client.GetData(object); !errors.Is(err, sim.ErrTransport) || errors.Is(err, iso7816.ErrNotTransmitted) {
					t.Fatalf("continuation failure marker: %v", err)
				}
				response, err := conn.Transmit([]byte{0, 0xC0, 0, 0, 0})
				if err != nil || len(response) != 258 || !bytes.Equal(response[:256], next[256:512]) ||
					response[256] != 0x61 || response[257] != byte(len(next)-512) {
					t.Fatalf("explicit continuation of delivered response: length %d, error %v", len(response), err)
				}
			}
			got, err := client.GetData(object)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("persisted object length = %d, want %d, err = %v", len(got), len(want), err)
			}
			late := []byte{0, 0xC0, 0, 0, 0}
			if response, err := conn.Transmit(late); response != nil || !errors.Is(err, sim.ErrUnmodeled) {
				t.Fatalf("unsolicited continuation: %X, %v", response, err)
			}
			if err := d.Problems(); !errors.Is(err, sim.ErrUnmodeled) || strings.Contains(err.Error(), kit.PIN()) {
				t.Fatalf("model gap diagnostic: %v", err)
			}
		})
	}
}
