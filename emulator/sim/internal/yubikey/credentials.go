package yubikey

import (
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func credentialCommand(x *driver.Exchange, fallback func(*driver.Exchange) (driver.Reply, error)) (driver.Reply, error) {
	verified := x.Session.PIN
	if x.Command.P2 == 0x80 && !x.Command.HasLe && !x.Command.Extended && len(x.Command.Data) == 3 {
		if x.Command.INS == 0x20 && x.Profile.ID == yubiKey543ID {
			x.Session.PIN = false
		}
		return driver.Status(driver.SWWrongData), nil
	}
	if x.Command.INS == 0x24 && x.Command.P2 == 0x80 && !x.Command.Extended && resetBlockingCommand(x.Command) {
		fallback = blockResetCredential
	}
	reply, err := fallback(x)
	if x.Profile.ID == yubiKey543ID && reply.SW == driver.SWConditions &&
		(x.Command.INS == 0x24 || x.Command.INS == 0x2c) && x.Command.P2 == 0x80 &&
		!x.Command.HasLe && !x.Command.Extended && len(x.Command.Data) == 16 {
		next := x.Command.Data[8:]
		for len(next) != 0 && next[len(next)-1] == 0xff {
			next = next[:len(next)-1]
		}
		digits := true
		for _, value := range next {
			digits = digits && value >= '0' && value <= '9'
		}
		if digits && len(next) >= 3 && len(next) <= 5 {
			reply.SW = driver.SWWrongData
		}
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
