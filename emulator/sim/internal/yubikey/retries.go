package yubikey

import (
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func supportsSetPINRetries(id string) bool {
	return id == neoID || id == yubiKey4ID || id == yubiKey543ID
}

func setPINRetries(p model, x *driver.Exchange) driver.Reply {
	if p.ID == yubiKey543ID && len(x.Command.Data) == 1 {
		return driver.Status(driver.SWWrongData)
	}
	if !x.Session.PIN || !x.Session.MGM {
		return driver.Status(driver.SWSecurityStatus)
	}
	pin, puk := int(x.Command.P1), int(x.Command.P2)
	validPIN := pin >= p.PIN.Min && pin <= p.PIN.Max
	validPUK := puk >= p.PUK.Min && puk <= p.PUK.Max
	if p.ID == neoID {
		if !validPIN {
			return driver.Status(iso7816.SwUnknown)
		}
		x.Session.PIN = false
	} else if !validPIN || !validPUK {
		return driver.Status(driver.SWWrongData)
	}
	x.State.PIN = profile.Retry{Value: []byte(driver.FactoryPIN), Max: pin, Left: pin}
	// NEO updates PIN before validating the requested PUK limit.
	if !validPUK {
		return driver.Status(iso7816.SwUnknown)
	}
	x.State.PUK = profile.Retry{Value: []byte(driver.FactoryPUK), Max: puk, Left: puk}
	x.Session.PINFresh = false
	return driver.Status(driver.SWOK)
}
