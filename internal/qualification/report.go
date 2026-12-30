// Package qualification writes versioned hardware and simulator evidence.
// Callers must pass only sanitized observations. Never include raw exchanges,
// errors supplied by a driver, reader identifiers, key bytes or credentials.
package qualification

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
)

// These optional linker values preserve the checkout revision for builds
// from linked Git worktrees when the Go tool omits VCS details.
var Revision, Modified string

type Backend struct {
	Fault    string `json:"simulated_fault,omitempty"`
	Name     string `json:"name"`
	Model    string `json:"model,omitempty"`
	Share    string `json:"share,omitempty"`
	Protocol string `json:"protocol,omitempty"`
}

type Exchange struct {
	Connection  uint64 `json:"connection"`
	Transaction uint64 `json:"transaction"`
	Frame       uint64 `json:"frame,omitempty"`
	Phase       string `json:"phase"`
	Kind        string `json:"kind"`
	Result      string `json:"result"`
	APDU        *Frame `json:"apdu,omitempty"`
}

type Frame struct {
	SelectAPDU   string `json:"select_apdu,omitempty"` // Only fixed, public SELECT by name commands.
	Header       string `json:"header"`
	Tag          string `json:"tag,omitempty"`
	Template     string `json:"template,omitempty"`
	Component    string `json:"component,omitempty"`
	Lc           int    `json:"lc"`
	Le           int    `json:"le"` // -1 is absent. Short Le=256 is encoded as 00.
	Extended     bool   `json:"extended"`
	Chained      bool   `json:"chained"`
	Continuation bool   `json:"continuation"`
	ResponseLen  int    `json:"response_length"`
	SW           string `json:"sw,omitempty"`
}

// Row represents one planned qualification scenario. Use NA for checks
// that do not apply and NOT_RUN for selected work left after a stop.
type Row struct {
	Issues                                                                                 []int
	ID, Stage, Operation, Slot, Algorithm                                                  string
	Selected                                                                               bool
	Outcome                                                                                string
	Create, Metadata, Public, Signature, Agreement, Certificate, Cleanup, Empty, Neighbors string
	PlannedMGM, MGM                                                                        int
	Step, Failure, Remaining                                                               string
}

type Bundle struct {
	artifacts []string
	dir       string
	events    *os.File
	sink      *json.Encoder
	seq       int
	failed    error
}

type Event struct {
	Seq       int    `json:"seq"`
	CaseID    string `json:"case_id"`
	Stage     string `json:"stage"`
	Slot      string `json:"slot,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	Type      string `json:"type"`
	Data      any    `json:"data"`
}

type Manifest struct {
	Tool              string    `json:"tool"`
	Schema            int       `json:"schema_version"`
	Stage             string    `json:"stage"`
	Backend           Backend   `json:"backend"`
	OS                string    `json:"os"`
	Arch              string    `json:"arch"`
	Go                string    `json:"go_version"`
	SDK               string    `json:"sdk_version,omitempty"`
	Revision          string    `json:"vcs_revision,omitempty"`
	Modified          *bool     `json:"vcs_modified,omitempty"`
	Status            string    `json:"status"`
	Failure           string    `json:"failure,omitempty"`
	Selected          int       `json:"selected"`
	Passed            int       `json:"passed"`
	Skipped           int       `json:"skipped"`
	Failed            int       `json:"failed"`
	NotRun            int       `json:"not_run"`
	PlannedMGM        int       `json:"planned_mgm"`
	ActualMGM         int       `json:"actual_mgm"`
	PossiblyRemaining []Residue `json:"possibly_remaining"`
}

type Residue struct {
	CaseID string `json:"case_id"`
	Slot   string `json:"slot"`
	State  string `json:"state"`
}

func New(dir string) (*Bundle, error) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	file, err := createEvidence(dir, "events.jsonl")
	if err != nil {
		return nil, err
	}
	return &Bundle{dir: dir, events: file, sink: json.NewEncoder(file)}, nil
}

func createEvidence(dir, name string) (*os.File, error) {
	return os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// Emit writes one event in wire order. A write error is sticky to prevent
// investigators accidentally treating a truncated trace as complete.
func (r *Bundle) Emit(event Event) error {
	if r.failed == nil {
		r.seq++
		event.Seq = r.seq
		r.failed = r.sink.Encode(event)
	}
	return r.failed
}

// Artifact saves an optional case-specific JSON document without overwriting files.
func (r *Bundle) Artifact(name string, value any) error {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "manifest.json" || filepath.Ext(name) != ".json" {
		return errors.New("invalid evidence filename")
	}
	file, err := createEvidence(r.dir, name)
	err = writeEvidence(file, err, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(value)
	})
	if err == nil {
		r.artifacts = append(r.artifacts, name)
	}
	return err
}

func NewManifest(tool, stage, status, failure string, source Backend, rows []Row) Manifest {
	m := Manifest{
		Tool: tool, Schema: 2, Stage: stage, Backend: source, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Go: runtime.Version(), Status: status, Failure: failure, PossiblyRemaining: []Residue{},
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		m.SDK = info.Main.Version
		for _, item := range info.Settings {
			switch item.Key {
			case "vcs.revision":
				m.Revision = item.Value
			case "vcs.modified":
				modified := item.Value == "true"
				m.Modified = &modified
			}
		}
	}
	if m.Revision == "" && Revision != "" {
		m.Revision = Revision
		if dirty, err := strconv.ParseBool(Modified); err == nil {
			m.Modified = &dirty
		}
	}
	for _, row := range rows {
		if !row.Selected {
			continue
		}
		m.Selected++
		m.PlannedMGM += row.PlannedMGM
		m.ActualMGM += row.MGM
		switch row.Outcome {
		case "PASS":
			m.Passed++
		case "SKIPPED", "REJECTED":
			m.Skipped++
		case "FAIL":
			m.Failed++
		default:
			m.NotRun++
		}
		if row.Remaining != "" && row.Remaining != "NONE" {
			m.PossiblyRemaining = append(m.PossiblyRemaining, Residue{row.ID, row.Slot, row.Remaining})
		}
	}
	return m
}

// Finish flushes the events before reporting a successful row. Sync the
// directory entries as well so incomplete evidence cannot look successful.
func (r *Bundle) Finish(m Manifest, rows []Row, syncDir func(string) error, appendix func(io.Writer) error) error {
	eventsErr := errors.Join(r.failed, r.events.Sync(), r.events.Close())
	matrixFile, matrixOpenErr := createEvidence(r.dir, "matrix.csv")
	matrixErr := writeEvidence(matrixFile, matrixOpenErr, func(w io.Writer) error {
		writer := csv.NewWriter(w)
		header := []string{"case_id", "stage", "operation", "slot", "algorithm", "selected", "outcome",
			"create", "metadata", "public", "signature", "agreement", "certificate", "cleanup", "empty", "neighbors",
			"planned_mgm", "actual_mgm", "last_step", "failure", "remaining", "issues"}
		if err := writer.Write(header); err != nil {
			return err
		}
		for _, row := range rows {
			issues := ""
			for i, n := range row.Issues {
				if i > 0 {
					issues += " "
				}
				issues += "#" + strconv.Itoa(n)
			}
			if err := writer.Write([]string{
				row.ID, row.Stage, row.Operation, row.Slot, row.Algorithm, strconv.FormatBool(row.Selected), row.Outcome,
				row.Create, row.Metadata, row.Public, row.Signature, row.Agreement, row.Certificate, row.Cleanup,
				row.Empty, row.Neighbors, strconv.Itoa(row.PlannedMGM), strconv.Itoa(row.MGM),
				row.Step, row.Failure, row.Remaining, issues,
			}); err != nil {
				return err
			}
		}
		writer.Flush()
		return writer.Error()
	})
	summaryFile, summaryOpenErr := createEvidence(r.dir, "summary.md")
	manifestFile, manifestOpenErr := createEvidence(r.dir, "manifest.json")
	// Make the final filenames durable before writing either reported status.
	directoryErr := errors.Join(syncDir(r.dir), syncDir(filepath.Dir(r.dir)))
	if errors.Join(eventsErr, matrixErr, summaryOpenErr, manifestOpenErr, directoryErr) != nil {
		m.Status, m.Failure = "STOPPED", "OUTPUT"
	}
	summaryErr := writeEvidence(summaryFile, summaryOpenErr, func(w io.Writer) error {
		return writeSummary(w, m, rows, appendix)
	})
	if summaryErr != nil {
		m.Status, m.Failure = "STOPPED", "OUTPUT"
	}
	manifestErr := writeEvidence(manifestFile, manifestOpenErr, func(w io.Writer) error {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(m)
	})
	return errors.Join(eventsErr, matrixErr, directoryErr, summaryErr, manifestErr)
}

func writeSummary(w io.Writer, m Manifest, rows []Row, appendix func(io.Writer) error) error {
	if _, err := fmt.Fprintf(w, "# %s qualification %s\n\nBackend `%s` · `%s`\n\n%d passed, %d skipped, %d failed, %d selected but unrun.\n\nMGM authentications started %d.\n",
		m.Tool, m.Stage, m.Backend.Name, m.Status, m.Passed, m.Skipped, m.Failed, m.NotRun, m.ActualMGM); err != nil {
		return err
	}
	if m.Backend.Fault != "" {
		if _, err := fmt.Fprintf(w, "Injected simulator fault `%s`.\n", m.Backend.Fault); err != nil {
			return err
		}
	}
	if m.PlannedMGM > 0 {
		if _, err := fmt.Fprintf(w, "Planned MGM authentications %d.\n", m.PlannedMGM); err != nil {
			return err
		}
	}
	if m.Failure != "" {
		if _, err := fmt.Fprintf(w, "\nStop reason `%s`.\n", m.Failure); err != nil {
			return err
		}
	}
	for _, row := range rows {
		if row.Selected {
			if _, err := fmt.Fprintf(w, "\n- `%s` %s", row.ID, row.Outcome); err != nil {
				return err
			}
			for _, issue := range row.Issues {
				if _, err := fmt.Fprintf(w, " [#%d](https://github.com/PeculiarVentures/piv-go/issues/%d)", issue, issue); err != nil {
					return err
				}
			}
			if row.Create == "REJECTED" || row.Agreement == "REJECTED" {
				if _, err := fmt.Fprint(w, " (direct refusal)"); err != nil {
					return err
				}
			}
			if row.Signature == "UNVERIFIED" {
				if _, err := fmt.Fprint(w, " (signature unverified)"); err != nil {
					return err
				}
			}
			if row.Failure != "" {
				if _, err := fmt.Fprintf(w, " (%s)", row.Failure); err != nil {
					return err
				}
			}
			if row.Step != "" {
				if _, err := fmt.Fprintf(w, " at `%s`", row.Step); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprintln(w, "."); err != nil {
				return err
			}
		}
	}
	for _, item := range m.PossiblyRemaining {
		if _, err := fmt.Fprintf(w, "\nSlot `%s` may contain test material after `%s` (`%s`).\n", item.Slot, item.CaseID, item.State); err != nil {
			return err
		}
	}
	if appendix != nil {
		return appendix(w)
	}
	return nil
}

func writeEvidence(file *os.File, openErr error, write func(io.Writer) error) error {
	if openErr != nil {
		return openErr
	}
	return errors.Join(write(file), file.Sync(), file.Close())
}

// Close abandons a bundle before its final reports are written.
func (r *Bundle) Close() error { return r.events.Close() }

func SyncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
