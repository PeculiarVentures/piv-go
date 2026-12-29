package yubikey

import (
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
)

func supportsSetPINRetries(id string) bool {
	return id == neoID || id == yubiKey4ID || id == yubiKey543ID
}

func setPINRetries(p model, x *driver.Exchange) driver.Reply {
	if !x.Session.PIN || !x.Session.MGM {
		return driver.Status(driver.SWSecurityStatus)
	}
	if len(x.Command.Data) != 0 && !p.usesLegacyCrypto() {
		return driver.Status(driver.SWWrongData)
	}
	pin, puk := int(x.Command.P1), int(x.Command.P2)
	if pin < p.PIN.Min || pin > p.PIN.Max || puk < p.PUK.Min || puk > p.PUK.Max {
		return driver.Status(driver.SWWrongData)
	}
	x.State.PIN = profile.Retry{Value: []byte(driver.FactoryPIN), Max: pin, Left: pin}
	x.State.PUK = profile.Retry{Value: []byte(driver.FactoryPUK), Max: puk, Left: puk}
	x.Session.PIN = p.ID != neoID
	x.Session.PINFresh = false
	return driver.Status(driver.SWOK)
}
