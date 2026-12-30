package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/PeculiarVentures/piv-go/internal/qualification"
)

type manifest = qualification.Manifest
type eventRecord = qualification.Event

type matrixRow struct {
	Case     testCase
	Selected bool
	Outcome  string
	Result   result
}

type report struct {
	*qualification.Bundle
	dir               string
	inventoryProfile  inventoryProfile
	inventoryCounters retryLimits
	inventorySlots    map[string]snapshotEvidence
	inventoryAudit    inventoryAudit
}

func newReport(dir string) (*report, error) {
	bundle, err := qualification.New(dir)
	if err != nil {
		return nil, err
	}
	return &report{Bundle: bundle, dir: dir, inventorySlots: make(map[string]snapshotEvidence)}, nil
}

func (r *report) emitFor(tc testCase) emitFunc {
	return func(kind string, data any) error {
		err := r.Emit(eventRecord{CaseID: tc.id(), Stage: tc.Stage, Slot: tc.slotName(), Algorithm: tc.Algorithm, Type: kind, Data: data})
		if err == nil && tc.Stage == "S0" {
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
		return err
	}
}

func matrix(rows []matrixRow) []qualification.Row {
	out := make([]qualification.Row, len(rows))
	for i, row := range rows {
		tc, res := row.Case, row.Result
		agreement := res.Agreement
		if agreement == "" {
			agreement = "NA"
		}
		out[i] = qualification.Row{
			Issues: []int{100}, ID: tc.id(), Stage: tc.Stage, Operation: tc.operation(), Slot: tc.slotName(), Algorithm: tc.Algorithm,
			Selected: row.Selected, Outcome: row.Outcome, Create: res.Create, Metadata: res.Metadata, Public: res.Public,
			Signature: res.Signature, Agreement: agreement, Certificate: res.Certificate, Cleanup: res.Cleanup, Empty: res.Empty,
			Neighbors: res.Neighbors, PlannedMGM: tc.plannedMGM(), MGM: res.MGM, Step: res.Step, Failure: res.Failure, Remaining: res.Remaining,
		}
	}
	return out
}

func newManifest(stage, status, failure string, source backendInfo, rows []matrixRow) manifest {
	return qualification.NewManifest("Fusion", stage, status, failure, source, matrix(rows))
}

func (r *report) finish(m manifest, rows []matrixRow) error {
	return r.finishWithSync(m, rows, syncDirectory)
}

func (r *report) finishWithSync(m manifest, rows []matrixRow, syncDir func(string) error) error {
	var extra func(io.Writer) error
	if m.Stage == "S0" {
		extra = r.writeInventorySummary
	}
	if err := r.Finish(m, matrix(rows), syncDir, extra); err != nil {
		return err
	}
	return r.Archive()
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
