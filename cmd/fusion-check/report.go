package main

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
	"strings"
)

type matrixRow struct {
	Case     testCase
	Selected bool
	Outcome  string
	Result   result
}

type report struct {
	dir               string
	events            *os.File
	sink              *json.Encoder
	seq               int
	failed            error
	inventoryProfile  inventoryProfile
	inventoryCounters retryLimits
	inventorySlots    map[string]snapshotEvidence
	inventoryAudit    inventoryAudit
}

type eventRecord struct {
	Seq       int    `json:"seq"`
	CaseID    string `json:"case_id"`
	Stage     string `json:"stage"`
	Slot      string `json:"slot,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	Type      string `json:"type"`
	Data      any    `json:"data"`
}

type manifest struct {
	Schema            int         `json:"schema_version"`
	Stage             string      `json:"stage"`
	Backend           backendInfo `json:"backend"`
	OS                string      `json:"os"`
	Arch              string      `json:"arch"`
	Go                string      `json:"go_version"`
	SDK               string      `json:"sdk_version,omitempty"`
	Revision          string      `json:"vcs_revision,omitempty"`
	Modified          *bool       `json:"vcs_modified,omitempty"`
	Status            string      `json:"status"`
	Failure           string      `json:"failure,omitempty"`
	Selected          int         `json:"selected"`
	Passed            int         `json:"passed"`
	Skipped           int         `json:"skipped"`
	Failed            int         `json:"failed"`
	NotRun            int         `json:"not_run"`
	PlannedMGM        int         `json:"planned_mgm"`
	ActualMGM         int         `json:"actual_mgm"`
	PossiblyRemaining []residue   `json:"possibly_remaining"`
}

type residue struct {
	CaseID string `json:"case_id"`
	Slot   string `json:"slot"`
	State  string `json:"state"`
}

func newReport(dir string) (*report, error) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	file, err := createEvidence(dir, "events.jsonl")
	if err != nil {
		return nil, err
	}
	return &report{dir: dir, events: file, sink: json.NewEncoder(file), inventorySlots: make(map[string]snapshotEvidence)}, nil
}

func createEvidence(dir, name string) (*os.File, error) {
	return os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func (r *report) emitFor(tc testCase) emitFunc {
	return func(kind string, data any) error {
		if r.failed != nil {
			return r.failed
		}
		r.seq++
		r.failed = r.sink.Encode(eventRecord{
			Seq: r.seq, CaseID: tc.id(), Stage: tc.Stage, Slot: tc.slotName(),
			Algorithm: tc.Algorithm, Type: kind, Data: data,
		})
		if r.failed == nil && tc.Stage == "S0" {
			switch evidence := data.(type) {
			case inventoryProfile:
				r.inventoryProfile = evidence
			case retryLimits:
				r.inventoryCounters = evidence
			case snapshotEvidence:
				r.inventorySlots[evidence.Slot] = evidence
			case inventoryAudit:
				r.inventoryAudit = evidence
			}
		}
		return r.failed
	}
}

func newManifest(stage, status, failure string, source backendInfo, rows []matrixRow) manifest {
	m := manifest{
		Schema: 1, Stage: stage, Backend: source, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Go: runtime.Version(), Status: status, Failure: failure, PossiblyRemaining: []residue{},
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
	for _, row := range rows {
		if !row.Selected {
			continue
		}
		m.Selected++
		m.PlannedMGM += row.Case.plannedMGM()
		m.ActualMGM += row.Result.MGM
		switch row.Outcome {
		case "PASS":
			m.Passed++
		case "SKIPPED":
			m.Skipped++
		case "FAIL":
			m.Failed++
		default:
			m.NotRun++
		}
		if row.Result.Remaining != "" && row.Result.Remaining != "NONE" {
			m.PossiblyRemaining = append(m.PossiblyRemaining, residue{row.Case.id(), row.Case.slotName(), row.Result.Remaining})
		}
	}
	return m
}

func (r *report) finish(m manifest, rows []matrixRow) error {
	return r.finishWithSync(m, rows, syncDirectory)
}

func (r *report) finishWithSync(m manifest, rows []matrixRow, syncDir func(string) error) error {
	eventsErr := errors.Join(r.failed, r.events.Sync(), r.events.Close())
	matrixFile, matrixOpenErr := createEvidence(r.dir, "matrix.csv")
	matrixErr := writeEvidence(matrixFile, matrixOpenErr, func(w io.Writer) error {
		writer := csv.NewWriter(w)
		header := []string{"case_id", "stage", "operation", "slot", "algorithm", "selected", "outcome",
			"create", "metadata", "public", "signature", "certificate", "cleanup", "empty", "neighbors",
			"planned_mgm", "actual_mgm", "last_step", "failure", "remaining"}
		if err := writer.Write(header); err != nil {
			return err
		}
		for _, row := range rows {
			tc, result := row.Case, row.Result
			if err := writer.Write([]string{
				tc.id(), tc.Stage, tc.operation(), tc.slotName(), tc.Algorithm, strconv.FormatBool(row.Selected), row.Outcome,
				result.Create, result.Metadata, result.Public, result.Signature, result.Certificate, result.Cleanup,
				result.Empty, result.Neighbors, strconv.Itoa(tc.plannedMGM()), strconv.Itoa(result.MGM),
				result.Step, result.Failure, result.Remaining,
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
		return r.writeSummary(w, m, rows)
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

func (r *report) writeSummary(w io.Writer, m manifest, rows []matrixRow) error {
	if _, err := fmt.Fprintf(w, "# Fusion qualification %s\n\nBackend `%s` · `%s`\n\n%d passed, %d skipped, %d failed, %d selected but unrun.\n\nMGM authentications started %d out of %d planned.\n",
		m.Stage, m.Backend.Name, m.Status, m.Passed, m.Skipped, m.Failed, m.NotRun, m.ActualMGM, m.PlannedMGM); err != nil {
		return err
	}
	if m.Failure != "" {
		if _, err := fmt.Fprintf(w, "\nStop reason `%s`.\n", m.Failure); err != nil {
			return err
		}
	}
	for _, row := range rows {
		if row.Selected {
			if _, err := fmt.Fprintf(w, "\n- `%s` %s", row.Case.id(), row.Outcome); err != nil {
				return err
			}
			if row.Result.Step != "" {
				if _, err := fmt.Fprintf(w, " at `%s`", row.Result.Step); err != nil {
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
	if m.Stage == "S0" {
		return r.writeInventorySummary(w)
	}
	return nil
}

func (r *report) writeInventorySummary(w io.Writer) error {
	profile := r.inventoryProfile
	if profile.Admin == "" {
		profile.Admin = "unverified"
	}
	if profile.Label == "" {
		profile.Label = "unverified"
	}
	if _, err := fmt.Fprintf(w, "\n## Inventory\n\nAdmin `%s` · Label class `%s` · PIN retries `%s` · MGM retries `%s`.\n",
		profile.Admin, profile.Label, retrySummary(r.inventoryCounters.PIN), retrySummary(r.inventoryCounters.MGM)); err != nil {
		return err
	}
	audits := make(map[string]inventorySlotAudit, len(fusionSlots))
	var verified, metadata, standard, mirror, sdk, reopened int
	for _, audit := range r.inventoryAudit.Slots {
		audits[audit.Slot] = audit
		if len(audit.Issues) == 0 {
			verified++
		}
		if audit.Metadata {
			metadata++
		}
		if audit.Standard {
			standard++
		}
		if audit.Mirror {
			mirror++
		}
		if audit.SDK {
			sdk++
		}
		if audit.Reopened {
			reopened++
		}
	}
	if _, err := fmt.Fprintf(w, "\nProfile %s. Retry counters %s.\n\nVerified %d/%d slots. Across both reads, %d had validated metadata, %d validated standard views, %d validated mirror views, %d SDK consistency, and %d matching reopened observations.\n",
		sdkStatus(r.inventoryAudit.Profile), sdkStatus(r.inventoryAudit.Counters),
		verified, len(fusionSlots), metadata, standard, mirror, sdk, reopened); err != nil {
		return err
	}
	if r.inventoryAudit.Counters == "below configured limits" {
		if _, err := fmt.Fprintln(w, "\nActive stages require both counters to be full."); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w, "\n| Slot | Confirmed empty | Metadata SW | Standard object | Mirror object | SDK metadata | SDK public | Issues |\n| --- | --- | --- | --- | --- | --- | --- | --- |"); err != nil {
		return err
	}
	for _, slot := range fusionSlots {
		e, exists := r.inventorySlots[slot.String()]
		audit, audited := audits[slot.String()]
		issues := "Unobserved"
		empty := "Unverified"
		if audited {
			issues = strings.Join(audit.Issues, ", ")
			if issues == "" {
				issues = "—"
				empty = emptySummary(e.Empty)
			}
		}
		metadataSW := "—"
		if exists && e.Metadata.SW != "" {
			metadataSW = fmt.Sprintf("`%s`", e.Metadata.SW)
		}
		if _, err := fmt.Fprintf(w, "| `%s` | %s | %s | %s | %s | %s | %s | %s |\n",
			slot, empty, metadataSW, inventoryObjectSummary(e.Standard), inventoryObjectSummary(e.Mirror),
			sdkStatus(e.SDKMetadata), sdkStatus(e.SDKPublic), issues); err != nil {
			return err
		}
	}
	return nil
}

func inventoryObjectSummary(e objectEvidence) string {
	if e.Tag == "" {
		return "—"
	}
	if e.SW == "" {
		return fmt.Sprintf("`%s` %s", e.Tag, e.Type)
	}
	return fmt.Sprintf("`%s` %s (`%s`)", e.Tag, e.Type, e.SW)
}

func retrySummary(counter retryLimit) string {
	if counter.Max == 0 {
		return "unverified"
	}
	return fmt.Sprintf("%d/%d", counter.Left, counter.Max)
}

func emptySummary(empty bool) string {
	if empty {
		return "Yes"
	}
	return "No"
}

func writeEvidence(file *os.File, openErr error, write func(io.Writer) error) error {
	if openErr != nil {
		return openErr
	}
	return errors.Join(write(file), file.Sync(), file.Close())
}
