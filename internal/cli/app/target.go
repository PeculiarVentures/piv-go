package app

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/PeculiarVentures/piv-go/adapters"
	adaptersall "github.com/PeculiarVentures/piv-go/adapters/all"
	"github.com/PeculiarVentures/piv-go/pcsc"
	"github.com/PeculiarVentures/piv-go/piv"
)

// CardContext abstracts the PC/SC context for production and tests.
type CardContext interface {
	ListReaders() ([]string, error)
	Connect(reader string) (piv.Card, error)
	Release() error
}

// CardContextFactory creates card contexts.
type CardContextFactory interface {
	NewContext() (CardContext, error)
}

type realCardContextFactory struct{}

type pcscContextAdapter struct {
	inner *pcsc.Context
}

func (realCardContextFactory) NewContext() (CardContext, error) {
	context, err := pcsc.NewContext()
	if err != nil {
		return nil, err
	}
	return &pcscContextAdapter{inner: context}, nil
}

func (a *pcscContextAdapter) ListReaders() ([]string, error) {
	return a.inner.ListReaders()
}

func (a *pcscContextAdapter) Connect(reader string) (piv.Card, error) {
	return a.inner.Connect(reader)
}

func (a *pcscContextAdapter) Release() error {
	return a.inner.Release()
}

// ResolvedTarget contains the runtime bound to one selected reader.
type ResolvedTarget struct {
	Summary   TargetSummary
	Session   *adapters.Session
	Runtime   *adapters.Runtime
	collector *adapters.TraceCollector
	closeFn   func() error
}

// Close releases the selected card and the underlying reader context.
func (t *ResolvedTarget) Close() error {
	if t == nil || t.closeFn == nil {
		return nil
	}
	return t.closeFn()
}

// TraceLines returns the collected APDU or operation trace.
func (t *ResolvedTarget) TraceLines() []string {
	if t == nil || t.Session == nil {
		return nil
	}
	return t.Session.TraceLog()
}

// TargetResolver selects readers, opens sessions, and resolves adapters.
type TargetResolver struct {
	factory  CardContextFactory
	registry *adapters.Registry
	input    io.Reader
	stderr   io.Writer
}

// NewTargetResolver creates a resolver backed by the provided context factory.
func NewTargetResolver(factory CardContextFactory, registry *adapters.Registry, input io.Reader, stderr io.Writer) *TargetResolver {
	if factory == nil {
		factory = realCardContextFactory{}
	}
	if registry == nil {
		registry = adaptersall.NewRegistry()
	}
	return &TargetResolver{factory: factory, registry: registry, input: input, stderr: stderr}
}

// Discover enumerates visible readers and safely probes them for PIV readiness.
func (r *TargetResolver) Discover(ctx context.Context) ([]DeviceInfo, error) {
	completed := startTargetJob(ctx, func() ([]DeviceInfo, error) {
		return r.discover(ctx)
	}, nil)
	select {
	case result := <-completed:
		return result.value, result.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *TargetResolver) discover(ctx context.Context) ([]DeviceInfo, error) {
	cardContext, err := r.factory.NewContext()
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = cardContext.Release()
	}()

	readers, err := listTargetReaders(ctx, cardContext)
	if err != nil {
		return nil, err
	}
	devices := make([]DeviceInfo, 0, len(readers))
	for _, reader := range readers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		devices = append(devices, r.probeReader(ctx, cardContext, reader))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return devices, nil
}

// Resolve selects one reader, connects to it, and returns a runtime.
func (r *TargetResolver) Resolve(ctx context.Context, options GlobalOptions) (*ResolvedTarget, error) {
	type readerChoice struct {
		reader string
		err    error
	}
	prompts, choices := make(chan []string), make(chan readerChoice)
	completed := startTargetJob(ctx, func() (*ResolvedTarget, error) {
		return r.resolve(ctx, options, func(readers []string) (string, error) {
			select {
			case prompts <- readers:
			case <-ctx.Done():
				return "", ctx.Err()
			}
			select {
			case choice := <-choices:
				return choice.reader, choice.err
			case <-ctx.Done():
				return "", ctx.Err()
			}
		})
	}, func(target *ResolvedTarget) { _ = target.Close() })
	for {
		select {
		case result := <-completed:
			return result.value, result.err
		case <-ctx.Done():
			return nil, ctx.Err()
		case readers := <-prompts:
			// Only the caller reads stdin. The worker holds an idle context
			// while waiting and can release it on cancellation.
			reader, err := r.promptReaderChoice(ctx, readers)
			select {
			case choices <- readerChoice{reader, err}:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
}

func (r *TargetResolver) resolve(ctx context.Context, options GlobalOptions, choose func([]string) (string, error)) (*ResolvedTarget, error) {
	cardContext, err := r.factory.NewContext()
	if err != nil {
		return nil, err
	}
	keepContext := false
	defer func() {
		if !keepContext {
			_ = cardContext.Release()
		}
	}()

	readers, err := listTargetReaders(ctx, cardContext)
	if err != nil {
		return nil, err
	}
	if len(readers) == 0 {
		return nil, TargetError("no-reader", "no PC/SC readers are available", "connect a reader and rerun piv devices")
	}

	selectionOrigin := options.ReaderOrigin
	selectedReader := options.Reader
	if selectedReader != "" {
		if !containsString(readers, selectedReader) {
			return nil, TargetError("reader-not-found", fmt.Sprintf("reader %q was not found", selectedReader), "rerun piv devices to list available readers")
		}
	} else {
		readyReaders := make([]string, 0)
		for _, reader := range readers {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			probe := r.probeReader(ctx, cardContext, reader)
			if probe.PIVReady {
				readyReaders = append(readyReaders, reader)
			}
		}
		switch len(readyReaders) {
		case 0:
			return nil, TargetError("no-target", "no PIV token is available", "insert a token and rerun piv devices")
		case 1:
			selectedReader = readyReaders[0]
			selectionOrigin = "auto"
		default:
			if options.NonInteractive {
				return nil, TargetError("ambiguous-target", "multiple PIV tokens are available and no default reader is configured", "rerun with --reader <name> or set one with piv config set default-reader <name>")
			}
			selectedReader, err = choose(readyReaders)
			if err != nil {
				return nil, err
			}
			selectionOrigin = "prompt"
		}
	}

	target, err := r.openTarget(ctx, cardContext, selectedReader, selectionOrigin, options)
	if err != nil {
		return nil, err
	}
	keepContext = true
	return target, nil
}

func (r *TargetResolver) openTarget(ctx context.Context, cardContext CardContext, reader string, selectionOrigin string, options GlobalOptions) (*ResolvedTarget, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	card, err := cardContext.Connect(reader)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, TargetError("reader-unavailable", fmt.Sprintf("unable to open reader %q", reader), "rerun piv devices or choose another reader")
	}
	var collector *adapters.TraceCollector
	wrappedCard := card
	sessionOptions := []adapters.SessionOption{adapters.WithReaderName(reader)}
	switch options.Trace {
	case TraceAPDU:
		collector = adapters.NewTraceCollector(adapters.TraceModeAPDUOnly)
		wrappedCard = piv.WithAPDULogger(card, collector)
		sessionOptions = append(sessionOptions, adapters.WithAPDULogSource(collector))
	case TraceOps:
		collector = adapters.NewTraceCollector(adapters.TraceModeAdapterOnly)
		sessionOptions = append(sessionOptions, adapters.WithObserver(collector))
	case TraceAll:
		collector = adapters.NewTraceCollector(adapters.TraceModeCombined)
		wrappedCard = piv.WithAPDULogger(card, collector)
		sessionOptions = append(sessionOptions, adapters.WithTraceCollector(collector))
	}

	client := piv.NewClient(wrappedCard)
	session := adapters.NewSession(client, sessionOptions...)
	if err := selectTargetPIV(ctx, client, reader); err != nil {
		_ = card.Close()
		return nil, err
	}

	runtime, err := r.resolveRuntime(session, options)
	if err != nil {
		_ = card.Close()
		return nil, err
	}

	return &ResolvedTarget{
		Summary: TargetSummary{
			Reader:    reader,
			Adapter:   adapterName(runtime.Adapter),
			Selection: selectionOrigin,
		},
		Session:   session,
		Runtime:   runtime,
		collector: collector,
		closeFn: sync.OnceValue(func() error {
			closeErr := card.Close()
			releaseErr := cardContext.Release()
			if closeErr != nil {
				return closeErr
			}
			return releaseErr
		}),
	}, nil
}

func (r *TargetResolver) resolveRuntime(session *adapters.Session, options GlobalOptions) (*adapters.Runtime, error) {
	adapter := strings.ToLower(strings.TrimSpace(options.Adapter))
	switch adapter {
	case "", "auto":
		return r.registry.ResolveRuntime(session)
	case "standard":
		return adapters.NewRuntime(session, nil), nil
	case "safenet", "yubikey":
		return r.registry.ResolveRuntimeByKey(session, adapter)
	default:
		return nil, UsageError(fmt.Sprintf("unsupported adapter %q", options.Adapter), "use auto, standard, safenet, or yubikey")
	}
}

func (r *TargetResolver) probeReader(ctx context.Context, cardContext CardContext, reader string) DeviceInfo {
	device := DeviceInfo{Reader: reader, Status: "unavailable"}
	card, err := cardContext.Connect(reader)
	if err != nil {
		device.Message = "reader is present but no card session is available"
		return device
	}
	device.CardPresent = true
	defer func() {
		_ = card.Close()
	}()

	client := piv.NewClient(card)
	if err := selectTargetPIV(ctx, client, reader); err != nil {
		device.Status = "card-present"
		device.Message = "PIV application is not selectable"
		return device
	}
	device.PIVReady = true
	device.Status = "ready"
	device.Adapter = adapterName(r.registry.Resolve(reader))
	return device
}

func listTargetReaders(ctx context.Context, cardContext CardContext) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	readers, err := cardContext.ListReaders()
	if err != nil {
		return nil, err
	}
	sort.Strings(readers)
	return readers, ctx.Err()
}

func selectTargetPIV(ctx context.Context, client *piv.Client, reader string) error {
	// Acquire the reader transaction before SELECT. A foreign transaction can
	// otherwise block the first APDU without going through BeginContext.
	return client.WithTransaction(ctx, func(scoped *piv.Client) error {
		if err := scoped.SelectForTransaction(); err != nil {
			targetErr := TargetError("token-not-ready", fmt.Sprintf("reader %q does not contain a ready PIV token", reader), "rerun piv doctor or choose another reader")
			targetErr.Cause = err
			return targetErr
		}
		return nil
	})
}

func (r *TargetResolver) promptReaderChoice(ctx context.Context, readers []string) (string, error) {
	reader := bufio.NewReader(r.input)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if r.stderr != nil {
			_, _ = fmt.Fprintln(r.stderr, "Multiple PIV tokens are available:")
			for index, item := range readers {
				_, _ = fmt.Fprintf(r.stderr, "  %d. %s\n", index+1, item)
			}
			_, _ = fmt.Fprint(r.stderr, "Select a reader by number: ")
		}
		line, err := reader.ReadString('\n')
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		if err != nil && err != io.EOF {
			return "", IOError("unable to read the selected reader", "rerun with --reader <name> or --non-interactive", err)
		}
		choice, parseErr := strconv.Atoi(strings.TrimSpace(line))
		if parseErr == nil && choice >= 1 && choice <= len(readers) {
			return readers[choice-1], nil
		}
		if err == io.EOF {
			return "", RefusedError("reader selection is required", "rerun with --reader <name> or --non-interactive")
		}
	}
}

func adapterName(adapter adapters.Adapter) string {
	if adapter == nil {
		return "standard"
	}
	return adapter.Name()
}

func containsString(values []string, candidate string) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

type targetJobResult[T any] struct {
	value T
	err   error
}

// startTargetJob keeps acquisition and cleanup on one worker. The unbuffered
// result channel transfers ownership only if the caller receives the result.
// Cancellation lets the caller return while the worker completes native calls
// and disposes of any target it could not hand off.
func startTargetJob[T any](ctx context.Context, job func() (T, error), discard func(T)) <-chan targetJobResult[T] {
	if ctx.Err() != nil {
		return nil
	}
	completed := make(chan targetJobResult[T])
	go func() {
		if ctx.Err() != nil {
			return
		}
		value, err := job()
		select {
		case completed <- targetJobResult[T]{value: value, err: err}:
		case <-ctx.Done():
			if discard != nil {
				discard(value)
			}
		}
	}()
	return completed
}
