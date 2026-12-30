package yubikey

import (
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func credentialCommand(x *driver.Exchange, fallback func(*driver.Exchange) (driver.Reply, error)) (driver.Reply, error) {
	verified := x.Session.PIN
	reply, handled := qualifiedCredentialRefusal(x)
	var err error
	if !handled {
		reply, err = fallback(x)
	}
	if err != nil || !verified {
		return reply, err
	}
	_, retryRefusal := iso7816.IsPINRetryStatus(reply.SW)
	credentialRefusal := retryRefusal || reply.SW == iso7816.SwAuthBlocked
	switch x.Command.INS {
	case 0x20:
		if x.Profile.ID == yubiKey4ID && credentialRefusal {
			x.Session.PIN = true
		}
	case 0x24:
		if x.Command.P2 == 0x80 && (reply.SW == driver.SWOK || credentialRefusal) &&
			(x.Profile.ID == yubiKey4ID || x.Profile.ID == yubiKey543ID) {
			x.Session.PIN = true
		}
	case 0x2c:
		if credentialRefusal || reply.SW == driver.SWOK &&
			(x.Profile.ID == yubiKey4ID || x.Profile.ID == yubiKey543ID) {
			x.Session.PIN = true
		}
	}
	return reply, nil
}

// qualifiedCredentialRefusal models the measured short APDUs without Le.
// Ordinary credential updates still use the shared PIV handlers.
func qualifiedCredentialRefusal(x *driver.Exchange) (driver.Reply, bool) {
	cmd := x.Command
	if cmd.HasLe || cmd.Extended {
		return driver.Reply{}, false
	}
	size := len(cmd.Data)
	if cmd.INS == 0x20 {
		if size == 0 || size == 8 {
			return driver.Reply{}, false
		}
		if x.Profile.ID == yubiKey543ID {
			if size != 1 {
				x.Session.PIN = false
			}
		} else if x.State.PIN.Blocked {
			return driver.Status(x.Profile.PIN.BlockedSW), true
		}
		return driver.Status(driver.SWWrongData), true
	}
	if size != 16 {
		return driver.Status(driver.SWWrongData), true
	}
	current := driver.TrimReferencePadding(cmd.Data[:8])
	next := driver.TrimReferencePadding(cmd.Data[8:])
	// An all-padding current reference is a wrong credential. On 5.4.3,
	// checking the current reference also takes precedence over a short replacement.
	if len(current) != 0 && (x.Profile.ID != yubiKey543ID || len(next) >= 6 || !profile.ValidReference(current)) {
		return driver.Reply{}, false
	}
	changePUK := cmd.INS == 0x24 && cmd.P2 == 0x81
	retry, limits := &x.State.PIN, x.Profile.PIN
	if changePUK || cmd.INS == 0x2c {
		retry, limits = &x.State.PUK, x.Profile.PUK
	}
	status := driver.CheckReference(limits, retry, current)
	if status == driver.SWOK {
		// The presented credential was valid, but the short replacement was not.
		return driver.Status(driver.SWWrongData), true
	}
	if !changePUK {
		x.Session.PIN = false
	}
	return driver.Status(status), true
}
