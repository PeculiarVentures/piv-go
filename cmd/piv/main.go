package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/PeculiarVentures/piv-go/internal/cli/app"
)

func main() {
	cli, err := newCLI(os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(9)
	}
	if err := runCLI(cli, os.Args[1:]); err != nil {
		var exitErr *app.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.Code)
		}
		_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(9)
	}
}

// runCLI executes the root command with the given args and normalizes
// pre-RunE Cobra errors (unknown flags, missing required flags, bad args)
// into the stable error contract: app.UsageError rendered through
// ErrorMapper->Formatter with the JSON envelope, returned as ExitError{1}.
// Errors already rendered by c.execute pass through untouched, and a
// *CLIError that escapes RunE keeps the existing defense-in-depth mapping.
func runCLI(cli *cli, args []string) error {
	cli.simRequested = simulationMentioned(args)
	root := cli.rootCommand()
	root.SetArgs(args)
	command, err := root.ExecuteC()
	if err == nil {
		return nil
	}
	var exitErr *app.ExitError
	if errors.As(err, &exitErr) {
		return err
	}
	if command != nil && command.Parent() != nil && command.Parent().Name() == "sim" {
		if mapped := simulatedManagementError(err); mapped != nil {
			err = mapped
		}
	}
	var cliErr *app.CLIError
	if errors.As(err, &cliErr) {
		// Defense in depth: any *CLIError that escapes RunE without going
		// through c.execute (e.g., a future parse-before-execute site) must
		// still render through ErrorMapper->Formatter with its mapped exit
		// code instead of falling through to raw exit 9.
		mapped := cli.mapper.Map(err)
		_ = cli.formatter.WriteError(cli.stdout, cli.stderr, mapped, wantsJSON(cli, args))
		code := mapped.ExitCode
		if code == 0 {
			code = 9
		}
		return &app.ExitError{Code: code}
	}
	usage := app.UsageError(err.Error(), "run with --help to inspect command usage")
	_ = cli.formatter.WriteError(cli.stdout, cli.stderr, usage, wantsJSON(cli, args))
	return &app.ExitError{Code: 1}
}

func simulationMentioned(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		name, _, _ := strings.Cut(arg, "=")
		if name == "--sim-store" || name == "--sim-id" || name == "--sim-touch" {
			return true
		}
	}
	return false
}

// wantsJSON reports whether error output must use the JSON envelope. The
// parsed persistent flag covers errors after flag parsing (bad args,
// missing required flags); scanning the raw args additionally covers flag
// parse failures where --json stands after the offending flag. When the
// flag occurs multiple times the last value wins, mirroring Cobra.
func wantsJSON(cli *cli, args []string) bool {
	if cli.jsonOutput {
		return true
	}
	found := false
	value := false
	for _, arg := range args {
		if arg == "--json" {
			found = true
			value = true
			continue
		}
		if flagValue, ok := strings.CutPrefix(arg, "--json="); ok {
			if parsed, parseErr := strconv.ParseBool(flagValue); parseErr == nil {
				found = true
				value = parsed
			}
		}
	}
	return found && value
}
