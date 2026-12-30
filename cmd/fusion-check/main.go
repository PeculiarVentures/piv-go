package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/PeculiarVentures/piv-go/piv"
	"golang.org/x/term"
)

const usage = `Usage: go run ./cmd/fusion-check --out NEW_DIRECTORY [options]
       go run ./cmd/fusion-check --list-readers

The default is S0, read-only inventory of a fresh ` + simulatorModel + ` simulator.

  --stage S0..S12         Run one stage. Defaults to S0.
  --out NEW_DIRECTORY   Create a fresh evidence bundle directory.
  --reader EXACT_NAME   Use this physical PC/SC reader exclusively when connected.
  --serial HEX          Require this exact card serial. Required for physical writes.
  --allow-write         Authorize a physical S1–S12 run on a disposable test card.
  --mgm HEX             Current AES-128 management key (32 hex digits).
  --pin PIN             Current PIN (1–8 UTF-8 bytes). Preserve leading zeros.
  --slots HEX[,HEX...]  Restrict to listed slots. Required for physical writes.
  --alg NAME            Restrict to p256, p384, rsa2048, rsa3072 or rsa1024 (S10 only).
  --confirm-reset      Confirm S12 full-token reset on a dedicated disposable card.
  --simulate-response-loss  Rehearse S11 response loss in one selected simulator slot.
  --skip-certificates   Omit the S2 certificate operations.
  --list-readers        Print exact physical reader names locally, then exit.

Physical S1–S12 prompts privately for each omitted credential. Command-line
values may appear in process listings, shell history and script logs.
`

type options struct {
	stage, out, reader, algorithm      string
	serial                             []byte
	cred                               credentials
	slots                              map[piv.Slot]bool
	skipCertificates, listReaders      bool
	confirmReset, simulateResponseLoss bool
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseOptions(args)
	defer clear(opts.cred.MGM)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		fmt.Fprint(stderr, usage)
		return 2
	}
	if opts.listReaders {
		readers, err := listPCSCReaders()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		for _, reader := range readers {
			fmt.Fprintln(stdout, reader)
		}
		return 0
	}
	rows := opts.selectedPlan()
	total := 0
	for _, row := range rows {
		if row.Selected {
			total++
		}
	}
	if total == 0 {
		fmt.Fprintln(stderr, "The selected stage has no cases matching the filters.")
		return 2
	}
	report, err := newReport(opts.out)
	if err != nil {
		fmt.Fprintln(stderr, "Could not create the evidence bundle. Use a new directory with an existing, writable parent.")
		return 1
	}
	return runSelected(opts, rows, report, stdout, stderr, physicalEnvironment{
		open: physicalBackend, configDir: os.UserConfigDir, readCredentials: readPhysicalCredentials, syncDir: syncDirectory,
	})
}

func parseOptions(args []string) (options, error) {
	var opts options
	var serial, slots string
	var allowWrite bool
	var credentialErr error
	flags := flag.NewFlagSet("fusion-check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.stage, "stage", "S0", "")
	flags.StringVar(&opts.out, "out", "", "")
	flags.StringVar(&opts.reader, "reader", "", "")
	flags.StringVar(&serial, "serial", "", "")
	flags.StringVar(&slots, "slots", "", "")
	flags.StringVar(&opts.algorithm, "alg", "", "")
	flags.BoolVar(&allowWrite, "allow-write", false, "")
	flags.Func("mgm", "", func(value string) error {
		if opts.cred.MGM != nil {
			credentialErr = errors.New("Provide --mgm only once.")
		} else {
			opts.cred.MGM, credentialErr = decodeMGM([]byte(value))
		}
		return credentialErr
	})
	flags.Func("pin", "", func(value string) error {
		// A missing PIN must not send the next flag (e.g. --help) to the card.
		// A literal leading dash is unambiguous with --pin=VALUE.
		token := args[len(args)-len(flags.Args())-1]
		if opts.cred.PIN != "" {
			credentialErr = errors.New("Provide --pin only once.")
		} else if strings.HasPrefix(value, "-") && token == value {
			credentialErr = errors.New("Provide a PIN after --pin. Use --pin=VALUE for a leading dash.")
		} else if !validPIN(value) {
			credentialErr = errInvalidPIN
		} else {
			opts.cred.PIN = value
		}
		return credentialErr
	})
	flags.BoolVar(&opts.skipCertificates, "skip-certificates", false, "")
	flags.BoolVar(&opts.confirmReset, "confirm-reset", false, "")
	flags.BoolVar(&opts.simulateResponseLoss, "simulate-response-loss", false, "")
	flags.BoolVar(&opts.listReaders, "list-readers", false, "")
	if err := flags.Parse(args); err != nil {
		// The flag package includes the rejected value in its own error.
		if credentialErr != nil {
			return opts, credentialErr
		}
		if errors.Is(err, flag.ErrHelp) {
			return opts, flag.ErrHelp
		}
		return opts, errors.New("Invalid command-line option.")
	}
	if flags.NArg() != 0 {
		return opts, errors.New("Unexpected positional argument.")
	}
	set := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if opts.listReaders {
		if len(set) != 1 {
			return opts, errors.New("Use --list-readers by itself.")
		}
		return opts, nil
	}
	opts.stage = strings.ToUpper(opts.stage)
	stageNumber, stageErr := strconv.Atoi(strings.TrimPrefix(opts.stage, "S"))
	if stageErr != nil || stageNumber < 0 || stageNumber > 12 || opts.stage != "S"+strconv.Itoa(stageNumber) {
		return opts, errors.New("Choose a stage from S0 through S12.")
	}
	if opts.stage == "S12" && !opts.confirmReset {
		return opts, errors.New("S12 resets the full token. Provide --confirm-reset for a dedicated disposable card.")
	}
	if opts.confirmReset && opts.stage != "S12" {
		return opts, errors.New("Use --confirm-reset only with S12.")
	}
	if opts.simulateResponseLoss && (opts.stage != "S11" || opts.reader != "") {
		return opts, errors.New("Use --simulate-response-loss only for a simulator S11 run.")
	}
	if opts.out == "" {
		return opts, errors.New("Provide a new evidence directory with --out.")
	}
	if set["reader"] && strings.TrimSpace(opts.reader) == "" {
		return opts, errors.New("Provide the exact PC/SC reader name with --reader.")
	}
	if set["serial"] {
		var err error
		if opts.serial, err = hex.DecodeString(serial); err != nil || len(opts.serial) == 0 || len(opts.serial) > 255 {
			return opts, errors.New("Provide the expected card serial as complete hexadecimal bytes.")
		}
		if opts.reader == "" {
			return opts, errors.New("Use --serial with a physical reader.")
		}
	}
	if set["slots"] {
		var valid bool
		if opts.slots, valid = parseSlots(slots); !valid {
			return opts, errors.New("Provide distinct PIV slot references as a comma-separated hexadecimal list.")
		}
	}
	if opts.simulateResponseLoss && len(opts.slots) != 1 {
		return opts, errors.New("Select one primary slot with --slots for the simulated GENERATE response loss.")
	}
	if set["alg"] {
		opts.algorithm = strings.ReplaceAll(strings.ToLower(opts.algorithm), "-", "")
		switch opts.algorithm {
		case "p256", "p384", "rsa2048", "rsa3072":
		case "rsa1024":
			if opts.stage != "S10" {
				return opts, errors.New("Managed Fusion RSA-1024 generation is refused by the SDK. Use S10 to record host refusal and direct card behavior separately.")
			}
		default:
			return opts, errors.New("Choose a supported algorithm with --alg.")
		}
	}
	if opts.stage == "S0" && (set["slots"] || set["alg"]) {
		return opts, errors.New("S0 inventories all 24 slots. Select S1–S12 to filter test cases.")
	}
	if opts.skipCertificates && opts.stage != "S2" {
		return opts, errors.New("Use --skip-certificates only with S2.")
	}
	if allowWrite && (opts.reader == "" || opts.stage == "S0") {
		return opts, errors.New("Use --allow-write with a physical reader and stage S1–S12.")
	}
	if (set["mgm"] || set["pin"]) && !allowWrite {
		return opts, errors.New("Use --mgm and --pin only for physical S1–S12 with --allow-write.")
	}
	if opts.reader != "" && opts.stage != "S0" && (!allowWrite || len(opts.serial) == 0 || len(opts.slots) == 0) {
		return opts, errors.New("Physical S1–S12 requires --allow-write, --serial, and an explicit --slots list.")
	}
	if opts.stage == "S12" && len(opts.slots) != 0 && len(opts.slots) != len(fusionSlots) {
		return opts, errors.New("Full token reset affects all 24 slots. List all slots or omit --slots for simulator rehearsal.")
	}
	return opts, nil
}

func (opts options) selectedPlan() []matrixRow {
	var rows []matrixRow
	for _, tc := range qualificationPlan() {
		selected := tc.Stage == opts.stage && (len(opts.slots) == 0 || opts.slots[tc.Slot] || tc.Mode == "reset-token") &&
			(opts.algorithm == "" || opts.algorithm == tc.Algorithm)
		if selected && opts.skipCertificates {
			tc.Certificates = false
		}
		initial := result{
			Create: "NOT_RUN", Metadata: "NOT_RUN", Public: "NOT_RUN", Signature: "NOT_RUN",
			Certificate: "NOT_RUN", Cleanup: "NOT_RUN", Empty: "NOT_RUN", Neighbors: "NOT_RUN",
		}
		if !tc.Certificates {
			initial.Certificate = "NA"
		}
		if tc.Slot == 0 {
			initial.Create, initial.Signature, initial.Cleanup, initial.Empty, initial.Neighbors = "NA", "NA", "NA", "NA", "NA"
		}
		rows = append(rows, matrixRow{Case: tc, Selected: selected, Outcome: "NOT_RUN", Result: initial})
	}
	return rows
}

type physicalEnvironment struct {
	open            func(string) (*backend, error)
	configDir       func() (string, error)
	readCredentials func(io.Writer, credentials) (credentials, error)
	syncDir         func(string) error
}

func runSelected(opts options, rows []matrixRow, r *report, stdout, stderr io.Writer, physical physicalEnvironment) int {
	source := backendInfo{Name: "sim", Model: simulatorModel}
	openBackend := simulatorBackend
	if opts.simulateResponseLoss {
		openBackend = simulatorFaultBackend
	}
	if opts.reader != "" {
		source = backendInfo{Name: "pcsc"}
		openBackend = func() (*backend, error) { return physical.open(opts.reader) }
	}
	var failure string
	var lock *stopMarker
	var retainMarker bool
	b, openErr := openBackend()
	if openErr != nil {
		failure = "BACKEND"
		switch {
		case errors.Is(openErr, errReaderNotFound):
			fmt.Fprintln(stderr, errReaderNotFound)
		case errors.Is(openErr, errPCSCUnavailable):
			fmt.Fprintln(stderr, errPCSCUnavailable)
		default:
			fmt.Fprintln(stderr, "Could not start the selected card backend.")
		}
	} else {
		cfg := runConfig{Open: b.open, Reader: b.reader, Serial: opts.serial, Cred: b.cred}
		if opts.reader != "" && opts.stage != "S0" {
			var path string
			configDir, err := physical.configDir()
			if err == nil {
				path = stopMarkerPath(configDir, opts.serial)
				err = checkStopMarker(path)
			}
			if err != nil {
				printMarkerFailure(stderr, path, err)
				failure = "STOP_MARKER"
			} else if cfg.Cred, err = physical.readCredentials(stderr, opts.cred); err != nil {
				fmt.Fprintln(stderr, err)
				failure = "CREDENTIAL_INPUT"
				if errors.Is(err, errCredentialInterrupted) {
					failure = "INTERRUPTED"
				}
			}
			if failure == "" && opts.stage == "S12" {
				var err error
				cfg.Cred.PUK, err = readResetPUK(stderr)
				if err != nil {
					failure = "CREDENTIAL_INPUT"
					fmt.Fprintln(stderr, "Could not read the current reset PUK.")
				}
			}
			cfg.BeforeSensitive = func() error {
				var err error
				if lock != nil {
					err = lock.checkOwnership()
				} else {
					lock, err = acquireStopMarker(path, physical.syncDir)
				}
				if err != nil {
					printMarkerFailure(stderr, path, err)
				}
				return err
			}
		}
		defer clear(cfg.Cred.MGM)
		if file, ok := stdout.(*os.File); opts.stage == "S0" && ok && term.IsTerminal(int(file.Fd())) {
			cfg.ShowSerial = func(serial []byte) { fmt.Fprintf(file, "Card serial (local only) %X\n", serial) }
		}
		if failure == "" {
			failure, retainMarker = runRows(cfg, rows, r)
		}
		if err := b.close(); err != nil && failure == "" {
			failure = "TRANSPORT"
		}
		source = b.info
	}
	if lock != nil {
		switch {
		case retainMarker:
			fmt.Fprintf(stderr, "Physical writes remain blocked by the persistent stop marker at %s\n", lock.path)
		default:
			if err := lock.release(physical.syncDir); err != nil {
				if failure == "" {
					failure = "STOP_MARKER"
				}
				fmt.Fprintf(stderr, "Could not durably remove the persistent stop marker at %s\n", lock.path)
			}
		}
	}
	status := "COMPLETE"
	if failure != "" {
		status = "STOPPED"
	}
	m := newManifest(opts.stage, status, failure, source, rows)
	if err := r.finish(m, rows); err != nil {
		failure = "OUTPUT"
		fmt.Fprintln(stderr, "Could not finish the evidence bundle.")
	}
	if failure != "" {
		fmt.Fprintf(stderr, "%s stopped (%s). See the evidence bundle.\n", opts.stage, failure)
		return 1
	}
	fmt.Fprintf(stdout, "%s complete on %s. %d passed, %d skipped. MGM %d/%d. Evidence written to %s.\n",
		opts.stage, source.Name, m.Passed, m.Skipped, m.ActualMGM, m.PlannedMGM, opts.out)
	return 0
}

func runRows(cfg runConfig, rows []matrixRow, report *report) (failure string, retainMarker bool) {
	if cfg.State == nil {
		cfg.State = &stageState{}
	}
	for i := range rows {
		row := &rows[i]
		if !row.Selected {
			continue
		}
		caseConfig := cfg
		caseConfig.Emit = report.emitFor(row.Case)
		if err := caseConfig.Emit("case-start", struct {
			PlannedMGM int `json:"planned_mgm"`
		}{row.Case.plannedMGM()}); err != nil {
			return "OUTPUT", false
		}
		var sensitiveStarted bool
		if cfg.BeforeSensitive != nil {
			caseConfig.BeforeSensitive = func() error {
				if err := cfg.BeforeSensitive(); err != nil {
					return err
				}
				sensitiveStarted = true
				return nil
			}
		}
		res, err := runCase(caseConfig, row.Case)
		retainMarker = sensitiveStarted && (res.Cleanup != pass || res.Empty != pass || res.Neighbors != pass || res.Remaining != "NONE")
		if err == nil && retainMarker {
			err = qualifyFailure("VERIFICATION", "physical case did not confirm cleanup")
			res.Failure = "VERIFICATION"
		}
		row.Outcome = "PASS"
		if (res.Create == "SKIPPED" || res.Create == "REJECTED" || res.Agreement == "REJECTED") && err == nil {
			row.Outcome = "SKIPPED"
		}
		if err != nil {
			row.Outcome = "FAIL"
			if errors.Is(err, errStopMarker) {
				res.Failure = "STOP_MARKER"
			} else if res.Failure == "" {
				res.Failure = "SDK"
			}
		}
		row.Result = res
		if err := caseConfig.Emit("case-end", struct {
			Outcome   string `json:"outcome"`
			Step      string `json:"step,omitempty"`
			Failure   string `json:"failure,omitempty"`
			Remaining string `json:"remaining,omitempty"`
			ActualMGM int    `json:"actual_mgm"`
		}{row.Outcome, res.Step, res.Failure, res.Remaining, res.MGM}); err != nil {
			return "OUTPUT", retainMarker
		}
		if err != nil {
			return res.Failure, retainMarker
		}
	}
	return "", false
}
