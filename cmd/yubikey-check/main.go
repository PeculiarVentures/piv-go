// Command yubikey-check collects sanitized PIV hardware evidence for #117.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"

	q "github.com/PeculiarVentures/piv-go/internal/qualification"
	"github.com/PeculiarVentures/piv-go/piv"
	"golang.org/x/term"
)

type options struct {
	reader, stage, out, firmware                string
	primary, retired                            piv.Slot
	serial                                      uint32
	allowWrite, confirmReset, interactive, list bool
}

func (o options) model() string { return "yubikey-5c-nfc-" + o.firmware }

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var opt options
	var serial, primary, retired string
	flags := flag.NewFlagSet("yubikey-check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opt.out, "out", "", "new private evidence directory (required)")
	flags.StringVar(&opt.stage, "stage", "S0", "S0 inspect, S1 objects, S2 crypto, S3 selection, S4 attestation, S5 touch, ALL (S0-S5), MOVE, S6 reset")
	flags.StringVar(&opt.firmware, "firmware", "5.7.4", "exact firmware (5.7.4 or 5.7.3)")
	flags.StringVar(&opt.reader, "reader", "", "exact PC/SC reader name (default in-memory simulator)")
	flags.StringVar(&serial, "serial", "", "expected physical card serial in decimal, required for unattended selection")
	flags.StringVar(&primary, "primary", "9A", "empty primary slot (hex)")
	flags.StringVar(&retired, "retired", "95", "empty retired slot (hex)")
	flags.BoolVar(&opt.list, "list-readers", false, "list connected PC/SC reader names locally and exit")
	flags.BoolVar(&opt.interactive, "interactive", false, "choose a physical reader and confirm the card locally (default ALL)")
	flags.BoolVar(&opt.allowWrite, "allow-write", false, "permit writes to a dedicated physical test card")
	flags.BoolVar(&opt.confirmReset, "confirm-reset", false, "S6 only: allow erasing all PIV state on the test card")
	if err := flags.Parse(args); err != nil {
		return opt, err
	}
	if flags.NArg() != 0 {
		return opt, errors.New("unexpected positional arguments")
	}
	if opt.list {
		if flags.NFlag() != 1 {
			return opt, errors.New("use --list-readers alone")
		}
		return opt, nil
	}
	if opt.out == "" {
		return opt, errors.New("--out must point to a new directory")
	}
	if opt.firmware != "5.7.4" && opt.firmware != "5.7.3" {
		return opt, errors.New("expected firmware 5.7.4 or 5.7.3")
	}
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if opt.interactive && !set["stage"] {
		opt.stage = "ALL"
	}
	opt.stage = strings.ToUpper(opt.stage)
	switch opt.stage {
	case "S0", "S1", "S2", "S3", "S4", "S5", "S6", "MOVE", "ALL":
	default:
		return opt, errors.New("unknown stage")
	}
	if (opt.stage == "S6") != opt.confirmReset {
		return opt, errors.New("--stage S6 and --confirm-reset must be used together")
	}
	if opt.interactive && (set["reader"] || set["serial"]) {
		return opt, errors.New("choose --interactive or --reader")
	}
	if set["reader"] && strings.TrimSpace(opt.reader) == "" {
		return opt, errors.New("empty reader")
	}
	p, e1 := strconv.ParseUint(primary, 16, 8)
	s, e2 := strconv.ParseUint(retired, 16, 8)
	if e1 != nil || e2 != nil || len(primary) != 2 || len(retired) != 2 || (p != 0x9a && p != 0x9c && p != 0x9d && p != 0x9e) || s < 0x82 || s > 0x95 {
		return opt, errors.New("invalid primary or retired slot")
	}
	opt.primary, opt.retired = piv.Slot(p), piv.Slot(s)
	if set["serial"] {
		value, err := strconv.ParseUint(serial, 10, 32)
		if err != nil || value == 0 || opt.reader == "" {
			return opt, errors.New("use --serial with the exact reader and a decimal serial")
		}
		opt.serial = uint32(value)
	}
	if opt.reader != "" && opt.stage != "S0" && (!opt.allowWrite || opt.serial == 0 || !set["primary"] || !set["retired"]) {
		return opt, errors.New("physical writes require --allow-write, --serial, --primary and --retired")
	}
	if opt.allowWrite && (opt.stage == "S0" || opt.reader == "") {
		return opt, errors.New("--allow-write requires explicit physical reader selection and a write stage")
	}
	return opt, nil
}

func prompt(label string) (string, error) {
	fmt.Fprint(os.Stderr, label)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line), err
}
func chooseReader() (string, error) {
	readers, err := q.Readers()
	if err != nil || len(readers) == 0 {
		return "", q.ErrReaderNotFound
	}
	for i, name := range readers {
		fmt.Fprintf(os.Stderr, "[%d] %s\n", i+1, name)
	}
	input, err := prompt("Test reader number: ")
	n, e := strconv.Atoi(input)
	if err != nil || e != nil || n < 1 || n > len(readers) {
		return "", q.ErrReaderNotFound
	}
	return readers[n-1], nil
}
func hidden(label string) ([]byte, error) {
	fmt.Fprint(os.Stderr, label)
	v, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil || len(v) == 0 {
		clear(v)
		return nil, errCredential
	}
	return v, nil
}
func (r *runner) credentials() error {
	if !r.physical {
		return nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errCredential
	}
	if r.opt.interactive {
		fmt.Fprintf(r.out, "Dedicated test card %d. Temporary keys in %s and %s. S3 uses an empty CHUID.\n", r.serial, r.primary, r.retired)
		input, err := prompt("Enter the decimal serial of the intended card to permit this run: ")
		if err != nil || input != strconv.FormatUint(uint64(r.serial), 10) {
			return errIdentity
		}
	}
	if r.opt.stage == "S6" {
		input, err := prompt("This erases ALL PIV data and resets credentials. Type RESET PIV to continue: ")
		if err != nil || input != "RESET PIV" {
			return errPolicy
		}
	}
	value, err := hidden("Current management key (hex): ")
	if err != nil {
		return err
	}
	defer clear(value)
	r.mgm = make([]byte, hex.DecodedLen(len(value)))
	if _, err := hex.Decode(r.mgm, value); err != nil || piv.ValidateManagementKey(r.mgmAlg, r.mgm) != nil {
		return errCredential
	}
	pin, err := hidden("Current PIV PIN: ")
	if err != nil {
		return err
	}
	defer clear(pin)
	if len(pin) < 6 || len(pin) > 8 {
		return errCredential
	}
	r.pin = string(pin)
	return nil
}
func (r *runner) execute() error {
	// Enumerate the same cases without executing callbacks so even a preflight
	// refusal produces an explicit NOT_RUN row for each outstanding operation.
	r.planning = true
	if err := r.stages(); err != nil {
		return err
	}
	r.planning = false
	defer func() { r.rows = append(r.rows, r.plan[len(r.rows):]...) }()
	if err := r.start(); err != nil {
		return err
	}
	return r.stages()
}

func (r *runner) stages() error {
	r.stage = "S0"
	if err := r.runCase("inventory", 0, 0, r.inventory); err != nil {
		return err
	}
	if !r.planning && r.physical {
		fmt.Fprintf(r.out, "Card serial (local only) %d\n", r.serial)
	}
	if r.opt.stage == "S0" {
		return nil
	}
	if !r.planning {
		if err := r.credentials(); err != nil {
			return err
		}
		r.active = true
	}
	for _, s := range []struct {
		name string
		run  func() error
	}{
		{"S1", r.diagnosticsStage}, {"S2", r.cryptoStage}, {"S3", r.reselectStage}, {"S4", r.attestStage}, {"S5", r.touchStage},
		{"MOVE", r.moveStage}, {"S6", r.resetStage},
	} {
		if r.opt.stage != s.name && !(r.opt.stage == "ALL" && s.name != "S6" && s.name != "MOVE") {
			continue
		}
		r.stage = s.name
		if err := s.run(); err != nil {
			return err
		}
	}
	return nil
}

func run(ctx context.Context, args []string, out io.Writer) int {
	opt, err := parseOptions(args, out)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	if opt.list {
		readers, err := q.Readers()
		if err != nil {
			fmt.Fprintln(out, err)
			return 1
		}
		for _, reader := range readers {
			fmt.Fprintln(out, reader)
		}
		return 0
	}
	if opt.interactive {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprintln(out, "An interactive terminal is required.")
			return 2
		}
		opt.reader, err = chooseReader()
		if err != nil {
			fmt.Fprintln(out, err)
			return 2
		}
	}
	bundle, err := q.New(opt.out)
	if err != nil {
		fmt.Fprintln(out, "Cannot create private evidence directory.")
		return 1
	}
	r := newRunner(ctx, opt, out, bundle)
	err = r.execute()
	if closeErr := r.close(); closeErr != nil && err == nil {
		err = q.ErrTransport
	}
	status := "COMPLETE"
	if err != nil {
		status = "STOPPED"
	}
	manifest := q.NewManifest("YubiKey", opt.stage, status, reason(err), r.source(), r.rows)
	if e := bundle.Finish(manifest, r.rows, q.SyncDirectory, nil); e != nil {
		fmt.Fprintln(out, "Could not finish the evidence bundle.")
		return 1
	}
	if e := bundle.Archive(); e != nil {
		fmt.Fprintln(out, "Cannot archive the evidence. The individual documents are in the output directory.")
		return 1
	}
	fmt.Fprintln(out, "Evidence saved to", opt.out+"/evidence.zip")
	fmt.Fprintf(out, "%s %s. %d passed, %d skipped, %d failed, %d unrun.\n", opt.stage, status, manifest.Passed, manifest.Skipped, manifest.Failed, manifest.NotRun)
	if manifest.Failure != "" {
		fmt.Fprintf(out, "Stopped (%s). Review summary.md before continuing.\n", manifest.Failure)
	}
	for _, residue := range manifest.PossiblyRemaining {
		fmt.Fprintf(out, "Check %s for possible remaining material from %s.\n", residue.Slot, residue.CaseID)
	}
	if err != nil {
		return 1
	}
	return 0
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stderr)
	cancel()
	os.Exit(code)
}
