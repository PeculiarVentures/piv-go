// Package driver defines the simulator's internal vendor boundary.
package driver

import (
	"crypto"
	"errors"
	"time"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/piv"
)

// Driver handles the model behavior outside the exchange and persistence engine.
type Driver interface {
	Route(profile.Profile, *Session, apdu.Command) Route
	Boundary(profile.Profile, *Session, Boundary) (dropChainINS byte)
	NewState(profile.Profile, *profile.State)
	Provision(profile.Profile, *profile.State, piv.Slot, byte) (crypto.PublicKey, error)
	ValidateState(profile.Profile, profile.State) error
}

// CommandClassAcceptor permits an exact vendor command whose CLA is outside
// the simulator's common ISO 7816 class coding.
type CommandClassAcceptor interface {
	AcceptCommandClass(profile.Profile, apdu.Command) bool
}

// Model binds an immutable driver configuration to a card definition.
type Model struct {
	Profile profile.Profile
	Driver  Driver
}

// Route classifies the incoming frame and supplies its command after reassembly.
// A driver may inspect the session while routing and changes it in Run or Boundary.
type Route struct {
	Class   Class
	Chain   bool
	HoldPIN bool
	ChainLe bool
	Run     func(*Exchange) (Reply, error)
}

// Exchange holds staged changes. Reference fields in the input are read-only
// until replaced or copied, since the engine can discard the exchange.
type Exchange struct {
	Profile              profile.Profile
	State                *profile.State
	Session              *Session
	Challenge            *[]byte
	Serial               uint32
	AttestationAlgorithm byte
	Command              apdu.Command
	PINFresh             bool
	Joined               bool
	ConnectionState      any
	Touch                func(TouchRequest) bool
}

// TouchRequest identifies a user-presence check performed by a vendor handler.
type TouchRequest struct {
	Reference byte
	Policy    byte
	CacheFor  time.Duration
}

type Reply struct {
	Data               []byte
	SW                 uint16
	Selector           string
	Drop               bool
	FirstResponseLimit int
	ClearTouch         bool
}

type Session struct {
	Selected [4]string
	PIN      bool
	PINFresh bool
	MGM      bool
	Vendor   any
}

type BoundaryKind uint8

const (
	BoundaryBegin BoundaryKind = iota + 1
	BoundaryEnd
	BoundaryReject
	BoundaryDamage
	BoundaryReset
	BoundaryChain
	BoundaryContinuation
	BoundaryCommand
)

// Boundary reports a transport or transaction transition. Command is set for
// a rejected frame, a framing reply or a reassembled command. A nonzero
// returned instruction discards a pending chain for that instruction.
type Boundary struct {
	Kind    BoundaryKind
	Command apdu.Command
}

type Class string

const (
	CommandSelect           = "select"
	CommandGetData          = "get-data"
	CommandPutData          = "put-data"
	CommandPutDataFinal     = "put-data-final"
	CommandMetadata         = "metadata"
	CommandVerify           = "verify"
	CommandChangeRef        = "change-ref"
	CommandResetRetry       = "reset-retry"
	CommandGAChallenge      = "ga-challenge"
	CommandGAResponse       = "ga-response"
	CommandSign             = "sign"
	CommandKeyAgreement     = "key-agreement"
	CommandGenerateKey      = "generate-key"
	CommandImportKey        = "import-key"
	CommandDeleteKey        = "delete-key"
	CommandSetManagementKey = "set-management-key"
	CommandGetResponse      = "get-response"
	CommandVendor           = "vendor"
)

var ErrUnmodeled = errors.New("sim: command is not modeled")

const (
	FactoryPIN = "123456"
	FactoryPUK = "12345678"
)

func NewSession(p profile.Profile) Session {
	var session Session
	for _, app := range p.Applets {
		if app.Initial {
			session.Selected[app.Channel] = app.Name
		}
	}
	return session
}

func NewState(p profile.Profile, impl Driver) profile.State {
	s := profile.NewState(p)
	impl.NewState(p, &s)
	return s
}

func Validate(p profile.Profile, impl Driver, s profile.State) error {
	if err := profile.Validate(p, s); err != nil {
		return err
	}
	return impl.ValidateState(p, s)
}
