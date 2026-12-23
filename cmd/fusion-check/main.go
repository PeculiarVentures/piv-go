package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/PeculiarVentures/piv-go/piv"
	"golang.org/x/term"
)

const usage = `Usage: go run ./cmd/fusion-check --out NEW_DIRECTORY [options]
       go run ./cmd/fusion-check --list-readers

The default is S0, read-only inventory of a fresh fusion-public@1 simulator.

  --stage S0..S7         Run one stage. Defaults to S0.
  --out NEW_DIRECTORY   Create a fresh evidence bundle directory.
  --reader EXACT_NAME   Use this physical PC/SC reader exclusively when connected.
  --serial HEX          Require this exact card serial. Required for physical writes.
  --allow-write         Authorize a physical S1–S7 run on a disposable test card.
  --slots HEX[,HEX...]  Restrict to listed slots. Required for physical writes.
  --alg NAME            Restrict to p256, p384, rsa1024, rsa2048, or rsa3072.
  --skip-certificates   Omit the S2 certificate operations.
  --list-readers        Print exact physical reader names locally, then exit.
`

type options struct {
	stage, out, reader, algorithm string
	serial                        []byte
	slots                         map[piv.Slot]bool
	skipCertificates, listReaders bool
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseOptions(args)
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
	return runSelected(opts, rows, report, stdout, stderr)
}

func parseOptions(args []string) (options, error) {
	var opts options
	var serial, slots string
	var allowWrite bool
	flags := flag.NewFlagSet("fusion-check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.stage, "stage", "S0", "")
	flags.StringVar(&opts.out, "out", "", "")
	flags.StringVar(&opts.reader, "reader", "", "")
	flags.StringVar(&serial, "serial", "", "")
	flags.StringVar(&slots, "slots", "", "")
	flags.StringVar(&opts.algorithm, "alg", "", "")
	flags.BoolVar(&allowWrite, "allow-write", false, "")
	flags.BoolVar(&opts.skipCertificates, "skip-certificates", false, "")
	flags.BoolVar(&opts.listReaders, "list-readers", false, "")
	if err := flags.Parse(args); err != nil {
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
	if len(opts.stage) != 2 || opts.stage[0] != 'S' || opts.stage[1] < '0' || opts.stage[1] > '7' {
		return opts, errors.New("Choose a stage from S0 through S7.")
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
	if set["alg"] {
		opts.algorithm = strings.ReplaceAll(strings.ToLower(opts.algorithm), "-", "")
		switch opts.algorithm {
		case "p256", "p384", "rsa1024", "rsa2048", "rsa3072":
		default:
			return opts, errors.New("Choose a supported algorithm with --alg.")
		}
	}
	if opts.stage == "S0" && (set["slots"] || set["alg"]) {
		return opts, errors.New("S0 inventories all 24 slots. Select S1–S7 to filter test cases.")
	}
	if opts.skipCertificates && opts.stage != "S2" {
		return opts, errors.New("Use --skip-certificates only with S2.")
	}
	if allowWrite && (opts.reader == "" || opts.stage == "S0") {
		return opts, errors.New("Use --allow-write with a physical reader and stage S1–S7.")
	}
	if opts.reader != "" && opts.stage != "S0" && (!allowWrite || len(opts.serial) == 0 || len(opts.slots) == 0) {
		return opts, errors.New("Physical S1–S7 requires --allow-write, --serial, and an explicit --slots list.")
	}
	return opts, nil
}

func (opts options) selectedPlan() []matrixRow {
	var rows []matrixRow
	for _, tc := range qualificationPlan() {
		selected := tc.Stage == opts.stage && (len(opts.slots) == 0 || opts.slots[tc.Slot]) &&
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

func runSelected(opts options, rows []matrixRow, r *report, stdout, stderr io.Writer) int {
	source := backendInfo{Name: "sim", Image: simulatorImage}
	openBackend := simulatorBackend
	if opts.reader != "" {
		source = backendInfo{Name: "pcsc"}
		openBackend = func() (*backend, error) { return physicalBackend(opts.reader) }
	}
	var failure string
	var lock *stopMarker
	var beganCases bool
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
			lock, failure = reservePhysicalRun(opts.serial, stderr)
			if failure == "" {
				var err error
				cfg.Cred, err = readPhysicalCredentials(stderr)
				if err != nil {
					failure = "CREDENTIAL_INPUT"
					fmt.Fprintln(stderr, err)
				}
			}
		}
		defer clear(cfg.Cred.MGM)
		if file, ok := stdout.(*os.File); opts.stage == "S0" && ok && term.IsTerminal(int(file.Fd())) {
			cfg.ShowSerial = func(serial []byte) { fmt.Fprintf(file, "Card serial (local only) %X\n", serial) }
		}
		if failure == "" {
			beganCases = true
			failure = runRows(cfg, rows, r)
		}
		if err := b.close(); err != nil && failure == "" {
			failure = "TRANSPORT"
		}
		source = b.info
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
	if lock != nil {
		if failure == "" || !beganCases {
			if err := lock.release(); err != nil {
				failure = "STOP_MARKER"
				fmt.Fprintln(stderr, "Could not remove the persistent stop marker.")
			}
		} else {
			fmt.Fprintln(stderr, "The persistent stop marker blocks further write runs for this serial.")
		}
	}
	if failure != "" {
		fmt.Fprintf(stderr, "%s stopped (%s). See the evidence bundle.\n", opts.stage, failure)
		return 1
	}
	fmt.Fprintf(stdout, "%s complete on %s. %d passed, %d skipped. MGM %d/%d. Evidence written to %s.\n",
		opts.stage, source.Name, m.Passed, m.Skipped, m.ActualMGM, m.PlannedMGM, opts.out)
	return 0
}

func runRows(cfg runConfig, rows []matrixRow, report *report) string {
	if cfg.State == nil {
		cfg.State = &stageState{}
	}
	for i := range rows {
		row := &rows[i]
		if !row.Selected {
			continue
		}
		cfg.Emit = report.emitFor(row.Case)
		if err := cfg.Emit("case-start", struct {
			PlannedMGM int `json:"planned_mgm"`
		}{row.Case.plannedMGM()}); err != nil {
			return "OUTPUT"
		}
		res, err := runCase(cfg, row.Case)
		row.Outcome = "PASS"
		if res.Create == "SKIPPED" && err == nil {
			row.Outcome = "SKIPPED"
		}
		if err != nil {
			row.Outcome = "FAIL"
			if res.Failure == "" {
				res.Failure = "SDK"
			}
		}
		row.Result = res
		if err := cfg.Emit("case-end", struct {
			Outcome   string `json:"outcome"`
			Step      string `json:"step,omitempty"`
			Failure   string `json:"failure,omitempty"`
			Remaining string `json:"remaining,omitempty"`
			ActualMGM int    `json:"actual_mgm"`
		}{row.Outcome, res.Step, res.Failure, res.Remaining, res.MGM}); err != nil {
			return "OUTPUT"
		}
		if err != nil {
			return res.Failure
		}
	}
	return ""
}
