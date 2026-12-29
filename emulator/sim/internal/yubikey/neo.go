package yubikey

import (
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

type neoManagementSession struct {
	previousApplet string
}

// NEO's Management handler uses this nonstandard four-byte deselect command.
func isNEODeselect(cmd apdu.Command) bool {
	return cmd.CLA == 0xa4 && cmd.INS == 0x04 && cmd.P1 == 0 && cmd.P2 == 0x08 &&
		len(cmd.Data) == 0 && !cmd.HasLe && !cmd.Extended
}

func (Driver) AcceptCommandClass(p profile.Profile, cmd apdu.Command) bool {
	return p.ID == neoID && isNEODeselect(cmd)
}

func selectNEOManagement(x *driver.Exchange) (driver.Reply, error) {
	app, _ := x.Profile.Applet(managementApplet)
	if x.Session.Selected[0] != managementApplet {
		x.Session.Vendor = neoManagementSession{previousApplet: x.Session.Selected[0]}
	}
	x.Session.Selected[0] = managementApplet
	x.Session.MGM = false
	*x.Challenge = nil
	return driver.Reply{Data: app.FCI, SW: driver.SWOK}, nil
}

func deselectNEOManagement(x *driver.Exchange) (driver.Reply, error) {
	if x.Session.Selected[0] == managementApplet {
		previous, _ := x.Session.Vendor.(neoManagementSession)
		x.Session.Selected[0] = previous.previousApplet
		x.Session.Vendor = nil
		x.Session.MGM = false
		*x.Challenge = nil
	}
	switch x.Session.Selected[0] {
	case profile.PIV:
		return driver.Status(iso7816.SwInsNotSupported), nil
	case otpApplet:
		return driver.Status(driver.SWOK), nil
	}
	return driver.Status(iso7816.SwClaNotSupported), nil
}

func rejectNEOManagementSelect(x *driver.Exchange) (driver.Reply, error) {
	if x.Command.HasLe {
		return driver.Status(driver.SWWrongLength), nil
	}
	return driver.Status(iso7816.SwInsNotSupported), nil
}
