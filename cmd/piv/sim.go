package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"

	"github.com/PeculiarVentures/piv-go/emulator/sim"
	"github.com/PeculiarVentures/piv-go/emulator/store"
	"github.com/PeculiarVentures/piv-go/internal/cli/app"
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
	case strings.HasPrefix(path, "piv setup "):
		return app.UnsupportedError("this operation is unavailable in virtual mode", "use piv sim restore to restore a virtual card", nil)
	case path == "piv key import":
		return app.UnsupportedError("private keys cannot be imported in virtual mode", "use a synthetic public object from the simulator catalog", nil)
	}
	return nil
}

type simExecution struct{ unmodeled atomic.Bool }

func (s *simExecution) resultError(err error) error {
	if s.unmodeled.Load() || errors.Is(err, sim.ErrUnmodeled) {
		return app.UnsupportedError("the command used an exchange this virtual card does not model", "see the emulator profile coverage", err)
	}
	return err
}

func (c *cli) useSimulatedTargets(ctx context.Context) *simExecution {
	run := new(simExecution)
	factory := simContextFactory{ctx: ctx, root: c.simStore, id: c.simID, stderr: c.stderr, run: run}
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
	stderr io.Writer
	run    *simExecution
}

func (f simContextFactory) NewContext() (app.CardContext, error) {
	dir, err := store.OpenDir(f.root)
	if err != nil {
		return nil, app.IOError("unable to open simulator store", "check the simulator store directory", err)
	}
	device, err := sim.Open(f.ctx, dir, f.id)
	if err != nil {
		_ = dir.Close()
		return nil, simulatedOpenError(err)
	}
	host, err := sim.NewHost(device)
	if err != nil {
		_ = device.Close()
		_ = dir.Close()
		return nil, simulatedOpenError(err)
	}
	info := device.Info()
	_, _ = fmt.Fprintf(f.stderr, "Emulator: %s (%s)\n", info.ID, info.ProfileID)
	return &simCardContext{host: host, device: device, dir: dir, stderr: f.stderr, run: f.run}, nil
}

func simulatedOpenError(err error) error {
	switch {
	case errors.Is(err, store.ErrInvalidID):
		return app.UsageError("invalid virtual card ID", "use piv sim list --store <directory> to list virtual cards")
	case errors.Is(err, store.ErrNotFound):
		return app.NotFoundError("virtual card was not found", "use piv sim list --store <directory> to list virtual cards", err)
	case errors.Is(err, store.ErrBusy):
		return app.RefusedError("virtual card is already open", "close the other virtual card session and retry", err)
	default:
		return app.IOError("unable to open virtual card", "inspect the instance and check its profile version", err)
	}
}

type simCardContext struct {
	host   *sim.Host
	device *sim.Device
	dir    *store.Dir
	stderr io.Writer
	run    *simExecution
}

func (c *simCardContext) ListReaders() ([]string, error) { return c.host.ListReaders() }

func (c *simCardContext) Connect(reader string) (piv.Card, error) {
	conn, err := c.host.Connect(reader)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *simCardContext) Release() error {
	problems := c.device.Problems()
	if errors.Is(problems, sim.ErrUnmodeled) {
		c.run.unmodeled.Store(true)
	}
	if errors.Is(problems, sim.ErrDurabilityDegraded) {
		_, _ = fmt.Fprintln(c.stderr, "Warning: virtual card was updated, but directory synchronization failed")
	}
	return errors.Join(c.host.Close(), c.dir.Close())
}
