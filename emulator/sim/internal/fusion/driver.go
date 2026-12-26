// Package fusion implements the SafeNet Fusion simulator driver.
package fusion

import (
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const putDataINS = 0xdb

// Driver implements SafeNet Fusion APDUs and their transaction boundaries.
type Driver struct{ parameters }

var _ driver.Driver = Driver{}

func (d Driver) Route(base profile.Profile, s *driver.Session, cmd apdu.Command) driver.Route {
	p := modelDefinition{Profile: base, parameters: d.parameters}
	route := driver.PIVRoute(base, s, cmd)
	signing := p.signingCommand(cmd)
	putData := cmd.INS == putDataINS && cmd.P1 == 0x3f && cmd.P2 == 0xff
	route.HoldPIN = signing && driver.IsRSAAlgorithm(cmd.P1)
	route.Chain = (route.HoldPIN || putData && p.putDataChaining) && driver.CanChainPIV(s, cmd)
	// Fusion permits short Le=00 on intermediate PUT DATA frames.
	route.ChainLe = p.keyOperations && putData && route.Chain

	switch {
	case p.keyOperations && !cmd.Proprietary && cmd.INS == 0x47:
		route.Class = driver.CommandGenerateKey
	case signing:
		route.Class = driver.CommandSign
	case cmd.INS == 0x87 && cmd.P1 == piv.AlgAES128 && cmd.P2 == byte(piv.SlotManagement):
		switch driver.AuthStep(cmd.Data) {
		case 0x81:
			route.Class = driver.CommandGAChallenge
		case 0x82:
			route.Class = driver.CommandGAResponse
		}
	}

	switch {
	case !cmd.Proprietary && cmd.INS == 0xa4 && cmd.P1 == 0x04 && cmd.P2 == 0:
		route.Run = p.selectApplet
	case cmd.Proprietary && cmd.Channel == 1 && cmd.INS == 0xcb && cmd.P1 == 0xdf && len(cmd.Data) == 0 && p.qualifiedReads:
		route.Run = p.adminInfo
	case cmd.Proprietary && cmd.Channel == 1 && cmd.INS == 0xcb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
		route.Run = p.metadata
	case cmd.Proprietary && s.Selected[cmd.Channel] == vendorApplet &&
		cmd.INS == 0xca && cmd.P1 == 0x01 && cmd.P2 == 0x04 && len(cmd.Data) == 0:
		route.Run = p.readVendorSerial
	case !cmd.Proprietary && s.Selected[cmd.Channel] == profile.PIV:
		route.Run = p.pivHandler(cmd, route.Run)
	}
	return route
}

func (p modelDefinition) pivHandler(cmd apdu.Command, fallback func(*driver.Exchange) (driver.Reply, error)) func(*driver.Exchange) (driver.Reply, error) {
	switch {
	case cmd.INS == 0xcb && cmd.P1 == 0x3f && cmd.P2 == 0xff:
		return func(x *driver.Exchange) (driver.Reply, error) {
			return p.readPublicData(x, fallback)
		}
	case p.qualifiedReads && cmd.INS == 0x20 && cmd.P1 == 0 && emptyVerify(cmd):
		switch cmd.P2 {
		case 0x80:
			return func(x *driver.Exchange) (driver.Reply, error) {
				if x.Command.HasLe || x.State.PIN.Blocked {
					return driver.Status(driver.RetrySW(x.State.PIN.Left)), nil
				}
				return fallback(x)
			}
		case 0x81:
			return func(*driver.Exchange) (driver.Reply, error) {
				return driver.Status(iso7816.SwReferencedDataNotFound), nil
			}
		}
	case cmd.INS == 0x87 && cmd.P1 == piv.AlgAES128 && cmd.P2 == byte(piv.SlotManagement):
		return p.authenticate
	case p.keyOperations && cmd.INS == 0x47:
		return generateKey
	case p.keyOperations && cmd.INS == 0x87 && cmd.P2 != byte(piv.SlotManagement):
		return sign
	case cmd.INS == putDataINS && cmd.P1 == 0x3f && cmd.P2 == 0xff:
		return p.writePublicData
	}
	return fallback
}
