package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync/atomic"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
	"github.com/PeculiarVentures/piv-go/internal/cli/simcmd"
	"github.com/PeculiarVentures/piv-go/internal/simdiag"
	"github.com/PeculiarVentures/piv-go/piv"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func (c *cli) validateSimulatedOptions(cmd *cobra.Command) error {
	if !flagChanged(cmd, "sim-store") || !flagChanged(cmd, "sim-id") || strings.TrimSpace(c.simStore) == "" || strings.TrimSpace(c.simID) == "" {
		return app.UsageError("virtual mode requires both --sim-store and --sim-id", "use piv sim list --store <directory> to list virtual cards")
	}
	if trace := strings.ToLower(strings.TrimSpace(c.trace)); flagChanged(cmd, "trace") && (trace == "apdu" || trace == "all") {
		return app.UsageError("raw APDU tracing is unavailable in virtual mode", "use --trace ops or --trace off")
	}
	var credentialFlag string
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		if credentialFlag == "" && strings.HasSuffix(flag.Name, "-env") {
			credentialFlag = flag.Name
		}
	})
	if credentialFlag != "" {
		return app.UsageError("--"+credentialFlag+" is unavailable in virtual mode", "enter synthetic credentials at the prompt or use the matching --*-stdin flag")
	}
	path := cmd.CommandPath()
	switch {
	case path == "piv diag apdu send":
		return app.UsageError("raw APDU input is unavailable in virtual mode", "use a named command with synthetic data")
	case path == "piv setup reset":
		adapter := strings.ToLower(strings.TrimSpace(c.adapter))
		if adapter != "" && adapter != "auto" && adapter != "yubikey" {
			return app.UsageError("virtual factory reset requires the YubiKey adapter", "use --adapter auto or --adapter yubikey")
		}
	case strings.HasPrefix(path, "piv setup "):
		return app.UnsupportedError("this operation is unavailable in virtual mode", "use piv sim restore to restore a virtual card", nil)
	case path == "piv key import":
		return app.UnsupportedError("private keys cannot be imported in virtual mode", "configure a synthetic slot key with piv sim create --from", nil)
	}
	return nil
}

type simExecution struct{ unmodeled atomic.Bool }

func (s *simExecution) resultError(err error) error {
	if mapped := simulatedStoreError(err); mapped != nil {
		return mapped
	}
	if s.unmodeled.Load() || errors.Is(err, sim.ErrUnmodeled) {
		return app.UnsupportedError("the command used an exchange this virtual card does not model", "see the model coverage in piv sim models --json", err)
	}
	return err
}

func (c *cli) useSimulatedTargets(ctx context.Context, reset bool) *simExecution {
	run := new(simExecution)
	factory := simContextFactory{ctx: ctx, root: c.simStore, id: c.simID, reset: reset, touch: c.simTouch, stderr: c.stderr, run: run}
	targets := app.NewTargetResolver(factory, nil, c.stdin, c.stderr)
	planner := app.NewOperationPlanner(c.stdin, c.stderr)
	c.info = app.NewInfoService(targets)
	c.mutations = app.NewMutationService(targets, planner, c.stdin, c.stderr)
	c.diag = app.NewDiagService(targets, planner, c.stdin)
	return run
}

type simContextFactory struct {
	ctx    context.Context
	root   string
	id     string
	reset  bool
	touch  bool
	stderr io.Writer
	run    *simExecution
}

func (f simContextFactory) NewContext() (app.CardContext, error) {
	dir, err := store.OpenDir(f.root)
	if err != nil {
		if mapped := simulatedStoreError(err); mapped != nil {
			return nil, mapped
		}
		return nil, app.IOError("unable to open simulator store", "check the simulator store directory", err)
	}
	var opts []sim.Option
	if f.touch {
		opts = append(opts, sim.WithTouchHandler(func(sim.TouchRequest) bool { return true }))
	}
	device, err := sim.Open(f.ctx, dir, f.id, opts...)
	if err != nil {
		_ = dir.Close()
		return nil, simulatedOpenError(err)
	}
	info := device.Info()
	if f.reset && info.AdapterKey != "yubikey" {
		_ = device.Close()
		_ = dir.Close()
		return nil, app.UnsupportedError("virtual factory reset requires a YubiKey model", "use piv sim restore to restore the saved initial state", nil)
	}
	_, _ = fmt.Fprintf(f.stderr, "Emulator: %s (%s)\n", info.ID, info.Model)
	return &simCardContext{reader: info.ReaderName, device: device, dir: dir, stderr: f.stderr, run: f.run}, nil
}

func simulatedOpenError(err error) error {
	if mapped := simulatedStoreError(err); mapped != nil {
		return mapped
	}
	return app.IOError("unable to open virtual card", "use piv sim inspect to check the saved card", err)
}

func simulatedStoreError(err error) *app.CLIError {
	switch {
	case errors.Is(err, store.ErrCommitUnknown):
		return &app.CLIError{
			Code: "partial-failure", ExitCode: 7, Cause: err,
			Message: "the virtual card may have changed before the store reported an error",
			Hint:    "check availability with piv sim list and the saved revision with piv sim inspect before retrying",
		}
	case errors.Is(err, store.ErrInvalidID):
		return app.UsageError("invalid virtual card ID", "use piv sim list --store <directory> to list virtual cards")
	case errors.Is(err, store.ErrNotFound):
		return app.NotFoundError("virtual card was not found", "use piv sim list --store <directory> to list virtual cards", err)
	case errors.Is(err, store.ErrBusy):
		return app.RefusedError("virtual card is already open", "close the other virtual card session and retry", err)
	case errors.Is(err, store.ErrExists):
		return app.RefusedError("virtual card already exists", "choose another virtual card ID", err)
	case errors.Is(err, store.ErrConflict):
		return app.RefusedError("virtual card revision conflicts with the operation", "inspect the saved revision before retrying", err)
	case errors.Is(err, store.ErrCorrupt):
		message, hint := simdiag.Describe(err)
		return app.IOError(message, hint, err)
	case errors.Is(err, store.ErrUnsafeStorage):
		return app.IOError("virtual card store is not a safe private directory", "check the store path, ownership, and permissions", err)
	case errors.Is(err, store.ErrUnsupportedVersion):
		message, hint := simdiag.Describe(err)
		return app.UnsupportedError(message, hint, err)
	case errors.Is(err, store.ErrUnsupportedPlatform):
		return app.UnsupportedError("the virtual card file store is unavailable on this platform", "use the file store on macOS or Linux", err)
	case errors.Is(err, store.ErrClosed):
		return app.IOError("virtual card store is closed", "open the instance again", err)
	case errors.Is(err, sim.ErrRepositoryIO):
		return app.IOError("unable to access the virtual card store", "check the store path, filesystem permissions, and available space", err)
	}
	return nil
}

func simulatedManagementError(err error) *app.CLIError {
	if mapped := simulatedStoreError(err); mapped != nil {
		return mapped
	}
	if errors.Is(err, simcmd.ErrSpecFile) {
		return app.IOError("unable to read virtual card specification", "check the --from file path and permissions", err)
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return app.IOError("unable to access the virtual card store", "check the store path and filesystem permissions", err)
	}
	return nil
}

type simCardContext struct {
	reader string
	device *sim.Device
	dir    *store.Dir
	stderr io.Writer
	run    *simExecution
	closed atomic.Bool
}

func (c *simCardContext) ListReaders() ([]string, error) {
	if c.closed.Load() {
		return nil, sim.ErrClosed
	}
	return []string{c.reader}, nil
}

func (c *simCardContext) Connect(reader string) (piv.Card, error) {
	if c.closed.Load() {
		return nil, sim.ErrClosed
	}
	if reader != c.reader {
		return nil, errors.New("virtual reader was not found")
	}
	conn, err := c.device.Connect()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *simCardContext) Release() error {
	c.closed.Store(true)
	err := errors.Join(c.device.Close(), c.dir.Close())
	problems := c.device.Problems()
	if errors.Is(problems, sim.ErrUnmodeled) {
		c.run.unmodeled.Store(true)
	}
	if errors.Is(problems, sim.ErrDurabilityDegraded) {
		_, _ = fmt.Fprintln(c.stderr, "Warning: virtual card was updated, but directory synchronization failed")
	}
	return err
}
