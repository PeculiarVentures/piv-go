// Package operation records command evidence for one named PIV operation.
package operation

import (
	"cmp"
	"slices"
	"sync"
)

// Role describes a command's effect in its enclosing operation.
type Role uint8

const (
	Unclassified Role = iota
	Read
	Select
	Present
	Prepare
	Target
	Verify
	Restore
)

func (r Role) mayWrite() bool {
	return r != Read && r != Select && r != Present && r != Verify
}

func (r Role) knownWrite() bool {
	return r == Prepare || r == Target || r == Restore
}

// Step identifies the logical command without recording any APDU data.
type Step struct {
	Stage       string
	Role        Role
	Object      uint
	Slot        byte
	Certificate bool // The target write carries the intended certificate.
	Required    bool // A companion command required by the complete postcondition.
}

// Layer separates outer protected frames from verified logical responses.
type Layer uint8

const (
	Plain        Layer = iota // A plaintext command frame and its response.
	Protected                 // A transport frame below SecureChannel.
	SecureResult              // A logical response, synthetic acknowledgement, or error from SecureChannel.
)

// Reply describes the evidence available at a frame boundary.
type Reply uint8

const (
	Uncertain Reply = iota
	Unsent
	Valid
	Synthetic
)

// Frame records a result at one exchange boundary.
type Frame struct {
	Layer        Layer
	Header       [4]byte
	Continuation bool
	Intermediate bool
	Reply        Reply
	Status       uint16 // Valid only when Reply is Valid.
}

// Command groups the frames of a single logical command.
type Command struct {
	step     Step
	mu       sync.Mutex
	frames   []Frame
	first    [1]Frame
	fallback *CommandEvidence
}

func NewCommand(step Step) *Command {
	command := &Command{step: step}
	command.frames = command.first[:0]
	return command
}

func (c *Command) Record(frame Frame) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.frames = append(c.frames, frame)
}

// DirectResponse reports an attested response to a single APDU without
// command fragments or GET RESPONSE.
func (c *Command) DirectResponse() (CommandEvidence, bool) {
	if direct := c.result().direct; direct != nil {
		return *direct, true
	}
	return CommandEvidence{}, false
}

// SuccessfulResponse reports an attested complete response with status 9000.
// Every frame, including any GET RESPONSE exchanges, must be accounted for.
func (c *Command) SuccessfulResponse() bool { return c.result().success }

// ConfirmFallback records that the caller verified an alternative
// postcondition after this rejected command. The rule qualifies the exact
// response it handled. The command remains recorded as transmitted.
func (c *Command) ConfirmFallback(rule func(CommandEvidence) bool) {
	direct := c.result().direct
	if direct == nil || (direct.Step.Role != Target && !direct.Step.Required) || direct.Status == 0x9000 || rule == nil || !rule(*direct) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fallback = direct
}

// CommandEvidence describes a direct response to a single-frame command.
// A refusal rule must qualify the exact command, stage and status.
type CommandEvidence struct {
	Step   Step
	Header [4]byte
	Status uint16
}

type commandResult struct {
	step       Step
	sent       bool
	uncertain  bool
	finalSent  bool
	success    bool
	superseded bool
	direct     *CommandEvidence
}

func (c *Command) result() commandResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := commandResult{step: c.step}
	var requests, finalRequests, lowerRequests int
	var continued, complete, valid = false, false, true
	var lastStatus uint16
	var header [4]byte
	for _, frame := range c.frames {
		result.uncertain = result.uncertain || frame.Reply == Uncertain
		if frame.Layer != SecureResult && !frame.Continuation && frame.Reply != Unsent {
			result.sent = true
			result.finalSent = result.finalSent || !frame.Intermediate
		}
		if frame.Layer == Protected {
			valid = valid && frame.Reply == Valid
			if frame.Continuation {
				continued = true
			} else {
				lowerRequests++
			}
			continue
		}
		if frame.Continuation {
			continued = true
		} else {
			requests++
			if !frame.Intermediate {
				finalRequests++
			}
			header = frame.Header
		}
		if frame.Intermediate {
			valid = valid && (frame.Reply == Synthetic || frame.Reply == Valid && frame.Status == 0x9000)
			continue
		}
		valid = valid && frame.Reply == Valid
		complete = frame.Status>>8 != 0x61
		lastStatus = frame.Status
	}
	complete = result.sent && valid && complete && finalRequests == 1
	result.success = complete && lastStatus == 0x9000
	if complete && requests == 1 && lowerRequests <= 1 && !continued {
		result.direct = &CommandEvidence{Step: c.step, Header: header, Status: lastStatus}
		result.superseded = c.fallback != nil && *c.fallback == *result.direct
	}
	return result
}

// Tracker collects evidence for one named operation. Its children forward
// command facts, while each operation decides its own postcondition.
type Tracker struct {
	id                  string
	parent              *Tracker
	suppressAPDULogging bool

	mu         sync.Mutex
	stage      string
	commands   map[*Command]struct{}
	confirmed  bool
	incomplete bool
	refuses    func(CommandEvidence) bool
}

func New(id string) *Tracker {
	return &Tracker{id: id, stage: "validation", commands: make(map[*Command]struct{})}
}

// NewSensitive creates a tracker that suppresses built-in APDU logging for
// all commands in its scope. Evidence is still recorded.
func NewSensitive(id string) *Tracker {
	tracker := New(id)
	tracker.suppressAPDULogging = true
	return tracker
}

// BindParent is called on a fresh tracker when it is attached to a client.
func (t *Tracker) BindParent(parent *Tracker) { t.parent = parent }

// SuppressesAPDULogging reports whether this tracker or a parent requested
// suppression of built-in APDU logging. A nil tracker is unscoped.
func (t *Tracker) SuppressesAPDULogging() bool {
	for scope := t; scope != nil; scope = scope.parent {
		if scope.suppressAPDULogging {
			return true
		}
	}
	return false
}

func (t *Tracker) SetStage(stage string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stage = stage
}

// Confirm records that the operation's full postcondition was verified.
func (t *Tracker) Confirm() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.confirmed = true
}

// MarkIncomplete declares that this operation includes untracked effects.
func (t *Tracker) MarkIncomplete() {
	for scope := t; scope != nil; scope = scope.parent {
		scope.mu.Lock()
		scope.incomplete = true
		scope.mu.Unlock()
	}
}

// QualifyRefusal supplies the device-specific rule for a direct refusal of
// this operation's sole write. It must be backed by evidence for the device.
func (t *Tracker) QualifyRefusal(rule func(CommandEvidence) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refuses = rule
}

func (t *Tracker) Observe(command *Command) {
	for scope := t; scope != nil; scope = scope.parent {
		scope.mu.Lock()
		scope.commands[command] = struct{}{}
		scope.mu.Unlock()
	}
}

// Result contains the facts used to construct the public operation error.
type Result struct {
	ID                string
	Stage             string
	Outcome           Outcome
	CertificateWrites []CertificateWrite
}

// CertificateWrite identifies a target certificate write that may have been sent.
type CertificateWrite struct {
	Slot   byte
	Object uint
}

type Outcome uint8

const (
	Unknown Outcome = iota
	NotSent
	Refused
	Applied
)

func (t *Tracker) Result() Result {
	t.mu.Lock()
	result := Result{ID: t.id, Stage: t.stage}
	confirmed, incomplete, refuses := t.confirmed, t.incomplete, t.refuses
	commands := make([]*Command, 0, len(t.commands))
	for command := range t.commands {
		commands = append(commands, command)
	}
	t.mu.Unlock()

	var writes int
	var direct *CommandEvidence
	var targetSucceeded, uncertainObservation bool
	allRequiredSucceeded := true
	certificateWrites := make(map[CertificateWrite]struct{})
	for _, command := range commands {
		exchange := command.result()
		switch exchange.step.Role {
		case Read, Verify, Present:
			// Even an optional response may inform the callback's conclusion.
			uncertainObservation = uncertainObservation || exchange.uncertain
		}
		if exchange.step.Role == Target || exchange.step.Required {
			allRequiredSucceeded = allRequiredSucceeded && (exchange.success || exchange.superseded)
		}
		if exchange.step.Role == Target {
			targetSucceeded = targetSucceeded || exchange.success
			if exchange.step.Certificate && exchange.finalSent {
				certificateWrites[CertificateWrite{Slot: exchange.step.Slot, Object: exchange.step.Object}] = struct{}{}
			}
		}
		if !exchange.sent || !exchange.step.Role.mayWrite() {
			continue
		}
		writes++
		direct = exchange.direct
		incomplete = incomplete || !exchange.step.Role.knownWrite()
	}
	for target := range certificateWrites {
		result.CertificateWrites = append(result.CertificateWrites, target)
	}
	slices.SortFunc(result.CertificateWrites, func(a, b CertificateWrite) int {
		if slotOrder := cmp.Compare(a.Slot, b.Slot); slotOrder != 0 {
			return slotOrder
		}
		return cmp.Compare(a.Object, b.Object)
	})
	switch {
	case incomplete:
	case writes == 0:
		result.Outcome = NotSent
	case confirmed && targetSucceeded && allRequiredSucceeded && !uncertainObservation:
		result.Outcome = Applied
	case !confirmed && writes == 1 && direct != nil && direct.Step.Role == Target && direct.Status != 0x9000 &&
		refuses != nil && refuses(*direct):
		result.Outcome = Refused
	}
	return result
}
