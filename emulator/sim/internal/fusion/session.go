package fusion

import (
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
)

type sessionState struct {
	transaction   transactionState
	ecReady       ecSetup
	pendingImport *importState
}

// transactionState tracks selections and MGM authentication within one outer
// transaction, independently of the carried card session.
type transactionState struct {
	active           bool
	adminSelected    bool
	mgmAuthenticated bool
}

func vendorState(s *driver.Session) sessionState {
	current, _ := s.Vendor.(sessionState)
	return current
}

func (s sessionState) save(session *driver.Session) {
	if s == (sessionState{}) {
		session.Vendor = nil
		return
	}
	session.Vendor = s
}

func (d Driver) Boundary(p profile.Profile, s *driver.Session, b driver.Boundary) (dropChainINS byte) {
	current := vendorState(s)
	switch b.Kind {
	case driver.BoundaryBegin, driver.BoundaryEnd, driver.BoundaryReject, driver.BoundaryContinuation:
		switch b.Kind {
		case driver.BoundaryBegin:
			current.transaction = transactionState{active: d.lifecycle}
		case driver.BoundaryEnd:
			current.transaction = transactionState{}
		}
		if d.keyOperations {
			current.ecReady = ecSetup{}
			current.pendingImport = nil
			dropChainINS = putDataINS
		}
	case driver.BoundaryDamage, driver.BoundaryReset:
		current = sessionState{}
	case driver.BoundaryChain:
		// GENERATE and public alias clears that follow EC setup are single frames.
		current.ecReady = ecSetup{}
	case driver.BoundaryCommand:
		if slot := current.ecReady.slot; slot != 0 && !generationFollowup(p, slot, b.Command) {
			current.ecReady = ecSetup{}
		}
		if current.pendingImport != nil && !keyWriteCommand(b.Command) {
			current.pendingImport = nil
		}
	}
	current.save(s)
	return dropChainINS
}

func (p modelDefinition) selectApplet(x *driver.Exchange) (driver.Reply, error) {
	s, cmd := x.Session, x.Command
	for _, app := range p.Applets {
		if app.Channel != cmd.Channel || !driver.MatchApplet(app, cmd.Data) {
			continue
		}
		current := vendorState(s)
		transaction := &current.transaction
		// The PIV reselect after admin discovery retains MGM if authentication
		// and admin selection both belong to this transaction.
		keepMGM := app.Name == profile.PIV && cmd.Channel == 0 &&
			s.Selected[0] == profile.PIV && s.Selected[1] == adminApplet &&
			transaction.adminSelected && transaction.mgmAuthenticated
		s.Selected[cmd.Channel] = app.Name
		if transaction.active && cmd.Channel == 1 {
			transaction.adminSelected = app.Name == adminApplet
		}
		if app.ResetAuth {
			s.PIN = false
			if !keepMGM {
				s.MGM = false
				transaction.mgmAuthenticated = false
			}
			current.ecReady = ecSetup{}
			*x.Challenge = nil
		}
		current.save(s)
		if p.keyOperations && app.Name == vendorApplet && len(cmd.Data) == 0 {
			return driver.Reply{Data: vendorFCI, SW: driver.SWOK}, nil
		}
		return driver.Reply{Data: app.FCI, SW: driver.SWOK}, nil
	}
	return driver.Status(p.SelectMissingSW), nil
}
