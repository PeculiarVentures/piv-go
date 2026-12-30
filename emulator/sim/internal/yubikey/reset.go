package yubikey

import (
	"bytes"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

// The SDK deliberately presents these invalid values while preparing PIV
// reset. They spend attempts even though padding is not a valid credential.
func resetBlockingCommand(cmd apdu.Command) bool {
	size := 8
	if cmd.INS == 0x2c {
		size = 16
	}
	return !cmd.HasLe && len(cmd.Data) == size && bytes.Count(cmd.Data, []byte{0xff}) == size
}

func blockResetCredential(x *driver.Exchange) (driver.Reply, error) {
	retry, limits := &x.State.PIN, x.Profile.PIN
	if x.Command.INS == 0x2c {
		retry, limits = &x.State.PUK, x.Profile.PUK
	}
	x.Session.PIN = false
	x.Session.PINFresh = false
	if retry.Blocked {
		return driver.Status(limits.BlockedSW), nil
	}
	driver.UseAttempt(retry)
	if retry.Blocked && limits.BlockOnLastFailure {
		return driver.Status(limits.BlockedSW), nil
	}
	return driver.Status(driver.RetrySW(retry.Left)), nil
}

func (d Driver) resetPIV(p model, x *driver.Exchange) (driver.Reply, error) {
	// The qualified cards ignore P1, P2 and short Le. YubiKey 5 rejects
	// command data before checking the credential counters.
	if len(x.Command.Data) != 0 && !p.usesLegacyCrypto() {
		return driver.Status(iso7816.SwWrongData), nil
	}
	if !x.State.PIN.Blocked || !x.State.PUK.Blocked {
		return driver.Status(driver.SWConditions), nil
	}
	next := driver.NewState(p.Profile, d)
	next.PIN = profile.Retry{Value: []byte(driver.FactoryPIN), Max: p.PIN.Default, Left: p.PIN.Default}
	next.PUK = profile.Retry{Value: []byte(driver.FactoryPUK), Max: p.PUK.Default, Left: p.PUK.Default}
	next.ManagementAlgorithm = p.ManagementAlgorithm
	next.ManagementKey = slices.Clone(p.FactoryManagementKey)
	*x.State = next
	*x.Session = driver.Session{Selected: x.Session.Selected}
	*x.Challenge = nil
	x.ConnectionState = nil
	return driver.Reply{SW: driver.SWOK, ClearTouch: true}, nil
}

// RetryLimitsReset recognizes limits changed by PIV reset or SET PIN RETRIES.
// State validation already checks both counters against the model's limits.
func (Driver) RetryLimitsReset(p profile.Profile, initial, current profile.State) bool {
	if supportsSetPINRetries(p.ID) {
		return initial.MGM.Max == current.MGM.Max
	}
	return current.PIN.Max == p.PIN.Default && current.PUK.Max == p.PUK.Default && initial.MGM.Max == current.MGM.Max
}
