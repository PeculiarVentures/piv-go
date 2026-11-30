package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PeculiarVentures/piv-go/emulator"
	"github.com/PeculiarVentures/piv-go/piv"
)

const transactionTestReader = "Contended test reader"

var targetNativeSteps = []string{"NewContext", "ListReaders", "Connect", "Begin", "SELECT", "End", "Disconnect", "Release"}

func TestTargetCancellationRetainsNativeResources(t *testing.T) {
	for _, action := range []string{"resolve", "discover"} {
		for _, tc := range []struct {
			blocked        string
			completedSteps int
			cleanup        []string
		}{
			{"NewContext", 1, []string{"Release"}},
			{"ListReaders", 2, []string{"Release"}},
			{"Connect", 3, []string{"Disconnect", "Release"}},
			{"Begin", 4, []string{"End", "Disconnect", "Release"}},
			{"SELECT", 5, []string{"End", "Disconnect", "Release"}},
			{"End", 6, []string{"Disconnect", "Release"}},
		} {
			t.Run(action+"/"+tc.blocked, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				native := newTargetNativeFixture(t, tc.blocked)
				resolver := NewTargetResolver(native, nil, nil, io.Discard)
				result := make(chan error, 1)
				go func() {
					if action == "discover" {
						_, err := resolver.Discover(ctx)
						result <- err
						return
					}
					target, err := resolver.Resolve(ctx, GlobalOptions{Reader: transactionTestReader, NonInteractive: true, Trace: TraceAll})
					if target != nil {
						t.Error("cancellation handed off a target")
						_ = target.Close()
					}
					result <- err
				}()
				awaitTargetSignal(t, native.entered, tc.blocked)
				cancel()
				requireTargetCancellation(t, result)
				prefix := targetNativeSteps[:tc.completedSteps]
				native.requireSteps(prefix)
				native.unblock()
				awaitTargetSignal(t, native.released, "Release")
				native.requireSteps(append(slices.Clone(prefix), tc.cleanup...))
			})
		}
	}
}

func TestTargetPreCanceledContextSkipsNativeCalls(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	native := newTargetNativeFixture(t, "")
	resolver := NewTargetResolver(native, nil, nil, io.Discard)
	if target, err := resolver.Resolve(ctx, GlobalOptions{Reader: transactionTestReader}); target != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled Resolve() = %v, %v", target, err)
	}
	if devices, err := resolver.Discover(ctx); devices != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled Discover() = %v, %v", devices, err)
	}
	native.requireSteps(nil)
}

func TestResolveTransfersOwnershipBeforeCancellation(t *testing.T) {
	native := newTargetNativeFixture(t, "")
	resolver := NewTargetResolver(native, nil, nil, io.Discard)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target, err := resolver.Resolve(ctx, GlobalOptions{Reader: transactionTestReader})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	native.requireSteps(targetNativeSteps[:6])
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	native.requireSteps(targetNativeSteps)
}

func TestDiscoverClosesItsResourcesBeforeHandingOffResults(t *testing.T) {
	native := newTargetNativeFixture(t, "")
	resolver := NewTargetResolver(native, nil, nil, io.Discard)
	devices, err := resolver.Discover(context.Background())
	if err != nil || len(devices) != 1 || !devices[0].PIVReady {
		t.Fatalf("Discover() = %+v, %v", devices, err)
	}
	native.requireSteps(targetNativeSteps)
}

func TestResolvePromptsBetweenProbeAndTargetTransactions(t *testing.T) {
	for _, mode := range []string{"choose", "cancel", "non-interactive"} {
		t.Run(mode, func(t *testing.T) {
			native := newTargetNativeFixture(t, "")
			native.readers = []string{"Reader B", "Reader A"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var printed bytes.Buffer
			prompted := false
			probes := append(slices.Clone(targetNativeSteps[:7]), targetNativeSteps[2:7]...)
			input := mutationInput(func() string {
				prompted = true
				native.requireSteps(probes)
				if mode == "cancel" {
					cancel()
					awaitTargetSignal(t, native.released, "idle context release during prompt")
				}
				return "2\n"
			})
			resolver := NewTargetResolver(native, nil, input, &printed)
			target, err := resolver.Resolve(ctx, GlobalOptions{NonInteractive: mode == "non-interactive"})
			switch mode {
			case "choose":
				if err != nil || target.Summary.Reader != "Reader B" || target.Summary.Selection != "prompt" {
					t.Fatalf("prompt result = %+v, %v", target, err)
				}
				if err := target.Close(); err != nil {
					t.Fatal(err)
				}
				native.requireSteps(append(probes, targetNativeSteps[2:]...))
			case "cancel":
				if target != nil || !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled prompt result = %+v, %v", target, err)
				}
				native.requireSteps(append(probes, "Release"))
			case "non-interactive":
				var cliErr *CLIError
				if target != nil || !errors.As(err, &cliErr) || cliErr.Code != "ambiguous-target" {
					t.Fatalf("non-interactive result = %+v, %v", target, err)
				}
				native.requireSteps(append(probes, "Release"))
			}
			if prompted != (mode != "non-interactive") || (printed.Len() != 0) != prompted {
				t.Fatalf("prompted=%t, output=%q", prompted, &printed)
			}
		})
	}
}

func TestResolveUsesOptionalBeginContextWithTracing(t *testing.T) {
	native := newTargetNativeFixture(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	native.beginContext = func(ctx context.Context) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}
	resolver := NewTargetResolver(native, nil, nil, io.Discard)
	result := make(chan error, 1)
	go func() {
		_, err := resolver.Resolve(ctx, GlobalOptions{Reader: transactionTestReader, Trace: TraceAll})
		result <- err
	}()
	awaitTargetSignal(t, entered, "BeginContext")
	cancel()
	requireTargetCancellation(t, result)
	awaitTargetSignal(t, native.released, "Release")
	native.requireSteps([]string{"NewContext", "ListReaders", "Connect", "BeginContext", "Disconnect", "Release"})
}

// targetNativeFixture models a legacy transport whose Close and Release act
// immediately, even when a native call is still pending.
type targetNativeFixture struct {
	t                  *testing.T
	block              string
	entered, proceed   chan struct{}
	released           chan struct{}
	resume             sync.Once
	readers            []string
	beginContext       func(context.Context) error
	mu                 sync.Mutex
	steps              []string
	context, card, txn bool
}

func newTargetNativeFixture(t *testing.T, block string) *targetNativeFixture {
	t.Helper()
	f := &targetNativeFixture{
		t: t, block: block, readers: []string{transactionTestReader},
		entered: make(chan struct{}), proceed: make(chan struct{}), released: make(chan struct{}),
	}
	t.Cleanup(f.unblock)
	return f
}

func (f *targetNativeFixture) unblock() { f.resume.Do(func() { close(f.proceed) }) }

func (f *targetNativeFixture) step(name string) {
	f.mu.Lock()
	f.steps = append(f.steps, name)
	f.mu.Unlock()
	if f.block == name {
		close(f.entered)
		<-f.proceed
	}
}

func (f *targetNativeFixture) requireSteps(want []string) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.steps, want) {
		f.t.Errorf("native calls = %v, want %v", f.steps, want)
	}
}

func (f *targetNativeFixture) NewContext() (CardContext, error) {
	f.step("NewContext")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.context {
		f.t.Error("unexpected second live native context")
	}
	f.context = true
	return f, nil
}

func (f *targetNativeFixture) ListReaders() ([]string, error) {
	f.step("ListReaders")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.context {
		f.t.Error("ListReaders used a released context")
	}
	return slices.Clone(f.readers), nil
}

func (f *targetNativeFixture) Connect(string) (piv.Card, error) {
	f.step("Connect")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.context || f.card {
		f.t.Error("Connect used a released context or retained an earlier card")
	}
	f.card = true
	if f.beginContext != nil {
		return targetContextCard{Card: f, native: f}, nil
	}
	return f, nil
}

func (f *targetNativeFixture) Begin() error {
	f.step("Begin")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.context || !f.card || f.txn {
		f.t.Error("Begin used a closed or busy card")
	}
	f.txn = true
	return nil
}

func (f *targetNativeFixture) Transmit(raw []byte) ([]byte, error) {
	f.step("SELECT")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.context || !f.card || !f.txn || len(raw) < 2 || raw[1] != 0xA4 {
		f.t.Errorf("SELECT transmitted outside an acquired transaction: %X", raw)
	}
	return emulator.BuildSuccessResponse(nil), nil
}

func (f *targetNativeFixture) End() error {
	f.step("End")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.context || !f.card || !f.txn {
		f.t.Error("End used a closed card or missing transaction")
	}
	f.txn = false
	return nil
}

func (f *targetNativeFixture) Close() error {
	f.step("Disconnect")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.context || !f.card || f.txn {
		f.t.Error("Disconnect used a closed context, closed card or active transaction")
	}
	f.card = false
	return nil
}

func (f *targetNativeFixture) Release() error {
	f.step("Release")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.context || f.card {
		f.t.Error("Release used a closed context or left a card connected")
	}
	f.context = false
	select {
	case <-f.released:
	default:
		close(f.released)
	}
	return nil
}

type targetContextCard struct {
	piv.Card
	native *targetNativeFixture
}

func (c targetContextCard) BeginContext(ctx context.Context) error {
	c.native.step("BeginContext")
	return c.native.beginContext(ctx)
}

func awaitTargetSignal(t *testing.T, signal <-chan struct{}, operation string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", operation)
	}
}

func requireTargetCancellation(t *testing.T, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("target selection error = %v, want context cancellation", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("target selection did not release control on cancellation")
	}
}
