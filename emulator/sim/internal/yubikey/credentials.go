package yubikey

import (
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

func retainCredentialPINAuthorization(x *driver.Exchange, fallback func(*driver.Exchange) (driver.Reply, error)) (driver.Reply, error) {
	verified := x.Session.PIN
	reply, err := fallback(x)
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
