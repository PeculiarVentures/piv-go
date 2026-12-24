package sim

import (
	"errors"
	"fmt"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
)

// CommandClass identifies an APDU without including its data.
type CommandClass string

const (
	CommandSelect           CommandClass = "select"
	CommandGetData          CommandClass = "get-data"
	CommandPutData          CommandClass = "put-data"
	CommandPutDataFinal     CommandClass = "put-data-final"
	CommandMetadata         CommandClass = "metadata"
	CommandVerify           CommandClass = "verify"
	CommandChangeRef        CommandClass = "change-ref"
	CommandResetRetry       CommandClass = "reset-retry"
	CommandGAChallenge      CommandClass = "ga-challenge"
	CommandGAResponse       CommandClass = "ga-response"
	CommandSign             CommandClass = "sign"
	CommandKeyAgreement     CommandClass = "key-agreement"
	CommandGenerateKey      CommandClass = "generate-key"
	CommandImportKey        CommandClass = "import-key"
	CommandDeleteKey        CommandClass = "delete-key"
	CommandSetManagementKey CommandClass = "set-management-key"
	CommandGetResponse      CommandClass = "get-response"
	CommandVendor           CommandClass = "vendor"
)

// FaultPoint controls when a planned fault interrupts an operation.
type FaultPoint string

const (
	FaultRejectBefore FaultPoint = "reject-before"
	// FaultRefuseGenerateKey makes a Fusion GENERATE return 6A80 before changing the card.
	FaultRefuseGenerateKey FaultPoint = "refuse-generate-key"
	FaultAbortBeforeCommit FaultPoint = "abort-before-commit"
	FaultDropAfterCommit   FaultPoint = "drop-after-commit"
	FaultCommitUnknown     FaultPoint = "commit-unknown"
	FaultEndFails          FaultPoint = "end-fails"
)

// Fault triggers at the numbered class match after it is injected. End faults
// count calls on acquired transactions and require an empty Class. CommitNew
// selects the repository outcome of a simulated unknown commit.
type Fault struct {
	Class      CommandClass
	Occurrence int
	Point      FaultPoint
	CommitNew  bool
}

type pendingFault struct {
	fault     Fault
	remaining int
}

func validateFault(f Fault) error {
	if f.Occurrence <= 0 || f.CommitNew && f.Point != FaultCommitUnknown {
		return ErrInvalidFault
	}
	switch f.Point {
	case FaultEndFails:
		if f.Class == "" {
			return nil
		}
	case FaultRefuseGenerateKey:
		if f.Class == CommandGenerateKey {
			return nil
		}
	case FaultRejectBefore, FaultAbortBeforeCommit, FaultDropAfterCommit, FaultCommitUnknown:
		switch f.Class {
		case CommandSelect, CommandGetData, CommandPutData, CommandPutDataFinal,
			CommandMetadata, CommandVerify, CommandChangeRef, CommandResetRetry,
			CommandGAChallenge, CommandGAResponse, CommandSign, CommandKeyAgreement, CommandGenerateKey, CommandImportKey, CommandDeleteKey,
			CommandSetManagementKey, CommandGetResponse, CommandVendor:
			return nil
		}
	}
	return ErrInvalidFault
}

// CounterKind distinguishes a finite counter from the lack of a reported limit.
type CounterKind string

const (
	CounterKnown     CounterKind = "known"
	CounterUnknown   CounterKind = "unknown"
	CounterUnlimited CounterKind = "unlimited"
)

// Counter is a safe view of a credential counter. Limit, Left, and Blocked
// describe finite counters.
type Counter struct {
	Kind    CounterKind `json:"kind"`
	Limit   int         `json:"limit"`
	Left    int         `json:"left"`
	Blocked bool        `json:"blocked"`
}

// CounterChange reports a before and after counter without credential data.
type CounterChange struct {
	Reference string
	Before    Counter
	After     Counter
}

// Event contains safe simulator diagnostics in chronological order.
type Event struct {
	Sequence       uint64
	Connection     uint64
	Kind           string
	Class          CommandClass
	Selector       string
	SW             uint16
	Fault          FaultPoint
	RevisionBefore uint64
	RevisionAfter  uint64
	CounterChanges []CounterChange
}

type eventLog struct {
	entries []Event
	next    uint64
}

func (log *eventLog) append(e Event) {
	e.Sequence = log.next + 1
	log.entries[log.next%uint64(len(log.entries))] = e
	log.next++
}

func (log *eventLog) dropped() uint64 {
	return log.next - min(log.next, uint64(len(log.entries)))
}

func (log *eventLog) copy() []Event {
	out := make([]Event, 0, min(log.next, uint64(len(log.entries))))
	for i := log.dropped(); i < log.next; i++ {
		e := log.entries[i%uint64(len(log.entries))]
		e.CounterChanges = slices.Clone(e.CounterChanges)
		out = append(out, e)
	}
	return out
}

func reportCounter(r profile.Retry, emptyKind CounterKind) Counter {
	if r.Max == 0 {
		return Counter{Kind: emptyKind}
	}
	return Counter{Kind: CounterKnown, Limit: r.Max, Left: r.Left, Blocked: r.Blocked}
}

func counters(s profile.State) map[string]Counter {
	return map[string]Counter{
		"pin": reportCounter(s.PIN, CounterUnknown),
		"puk": reportCounter(s.PUK, CounterUnknown),
		"mgm": reportCounter(s.MGM, CounterUnlimited),
	}
}

func changedCounters(before, after profile.State) []CounterChange {
	previous, current := counters(before), counters(after)
	var changes []CounterChange
	for _, key := range []string{"pin", "puk", "mgm"} {
		if previous[key] != current[key] {
			changes = append(changes, CounterChange{Reference: key, Before: previous[key], After: current[key]})
		}
	}
	return changes
}

func (d *Device) markMatches(class CommandClass) {
	for i := range d.faults {
		p := &d.faults[i]
		if p.remaining >= 0 && (p.fault.Class == class || p.fault.Class == CommandPutData && class == CommandPutDataFinal) {
			p.remaining--
		}
	}
}

func (d *Device) takeFault(class CommandClass, points ...FaultPoint) Fault {
	for i, p := range d.faults {
		if p.remaining != 0 || !slices.Contains(points, p.fault.Point) ||
			(p.fault.Class != class && (p.fault.Class != CommandPutData || class != CommandPutDataFinal)) {
			continue
		}
		d.faults = slices.Delete(d.faults, i, i+1)
		return p.fault
	}
	return Fault{}
}

func (d *Device) problems() error {
	var problems []error
	if d.unmodeled != 0 {
		problems = append(problems, fmt.Errorf("%w: %d frame(s)", ErrUnmodeled, d.unmodeled))
	}
	if len(d.faults) != 0 {
		problems = append(problems, fmt.Errorf("%w: %d fault(s)", ErrUnusedFaults, len(d.faults)))
	}
	if d.durabilityDegraded {
		problems = append(problems, ErrDurabilityDegraded)
	}
	return errors.Join(problems...)
}
