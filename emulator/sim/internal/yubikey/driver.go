// Package yubikey models YubiKey-specific applets and PIV commands.
package yubikey

import (
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

type Driver struct{ parameters }

var _ driver.Driver = Driver{}

func (Driver) Boundary(profile.Profile, *driver.Session, driver.Boundary) byte { return 0 }

func (d Driver) Route(common profile.Profile, session *driver.Session, cmd apdu.Command) driver.Route {
	p := model{Profile: common, parameters: d.parameters}
	route := driver.PIVRoute(common, session, cmd)
	if common.ID == neoID {
		if isNEODeselect(cmd) {
			return driver.Route{Class: driver.CommandSelect, Run: deselectNEOManagement}
		}
		if route.Run != nil && route.Class == driver.CommandSelect {
			management, _ := common.Applet(managementApplet)
			if cmd.Channel == management.Channel && driver.MatchApplet(management, cmd.Data) {
				route.Run = selectNEOManagement
				return route
			}
			if session.Selected[cmd.Channel] == managementApplet {
				route.Run = rejectNEOManagementSelect
				return route
			}
		}
	}
	if route.Run != nil {
		if common.ID == yubiKey543ID && route.Class == driver.CommandSelect {
			fallback := route.Run
			route.Run = func(x *driver.Exchange) (driver.Reply, error) {
				return selectYubiKey543(x, fallback)
			}
		}
		if (route.Class == driver.CommandVerify || route.Class == driver.CommandResetRetry) && resetBlockingCommand(cmd) {
			route.Run = blockResetCredential
		}
		if (common.ID == neoID || common.ID == yubiKey4ID || common.ID == yubiKey543ID) &&
			(route.Class == driver.CommandVerify || route.Class == driver.CommandChangeRef || route.Class == driver.CommandResetRetry) {
			fallback := route.Run
			route.Run = func(x *driver.Exchange) (driver.Reply, error) {
				return credentialCommand(x, fallback)
			}
		}
		if p.Firmware != nil && p.Firmware[0] == 5 && route.Class == driver.CommandGetData {
			fallback := route.Run
			route.Run = func(x *driver.Exchange) (driver.Reply, error) {
				return readYubiKey5Data(x, fallback)
			}
		}
		return route
	}
	route.Run = d.dispatch
	route.Class = commandClass(p, cmd, route.Class)
	rsaSign := isSigningCommand(p, cmd) && driver.IsRSAAlgorithm(cmd.P1)
	putData := p.putDataChaining && cmd.INS == 0xdb && cmd.P1 == 0x3f && cmd.P2 == 0xff
	importKey := (p.qualifiedCrypto || len(p.importAlgorithms) != 0) && cmd.INS == piv.InsImportKey
	route.Chain = (rsaSign || putData || importKey) && driver.CanChainPIV(session, cmd)
	route.HoldPIN = rsaSign
	return route
}

func selectYubiKey543(x *driver.Exchange, fallback func(*driver.Exchange) (driver.Reply, error)) (driver.Reply, error) {
	channel := x.Command.Channel
	wasPIV := x.Session.Selected[channel] == profile.PIV
	pin, mgm := x.Session.PIN, x.Session.MGM
	reply, err := fallback(x)
	if err == nil && wasPIV && x.Session.Selected[channel] == profile.PIV {
		// SELECT leaves PIN Always verification available, even when an
		// unknown AID is rejected and PIV stays active.
		x.Session.PINFresh = x.PINFresh
		if reply.SW == driver.SWOK {
			x.Session.PIN, x.Session.MGM = pin, mgm
		}
	}
	return reply, err
}

func readYubiKey5Data(x *driver.Exchange, fallback func(*driver.Exchange) (driver.Reply, error)) (driver.Reply, error) {
	selector, rest, ok := driver.ParseSelector(x.Command.Data, 0x5c)
	address := driver.AppletAddress(x.Profile, profile.PIV, profile.PIVData, selector)
	if binding, bound := x.Profile.Binding(address); ok && bound && binding.Property == "attestation-certificate" {
		return readAttestationCertificate(x)
	}
	if ok && len(rest) == 0 {
		switch address.Selector {
		case "7E":
			if x.Profile.ID == yubiKey543ID {
				// The Discovery Object contains the full PIV AID and PIN usage policy.
				fields := append(iso7816.EncodeTLV(0x4f, profile.PIVAID()), iso7816.EncodeTLV(0x5f2f, []byte{0x40, 0x00})...)
				return driver.Reply{Data: iso7816.EncodeTLV(0x7e, fields), SW: driver.SWOK, Selector: "7E"}, nil
			}
		case "5FC103", "5FC108", "5FC109", "5FC121":
			if !x.Session.PIN {
				return driver.Status(driver.SWSecurityStatus), nil
			}
		}
	}
	return fallback(x)
}

func commandClass(p model, cmd apdu.Command, fallback driver.Class) driver.Class {
	nativeManagement := p.ManagementAlgorithm != 0 && !cmd.Proprietary
	switch cmd.INS {
	case 0x47:
		if nativeManagement {
			return driver.CommandGenerateKey
		}
	case piv.InsImportKey:
		if (p.qualifiedCrypto || len(p.importAlgorithms) != 0) && !cmd.Proprietary {
			return driver.CommandImportKey
		}
	case 0x87:
		if isSigningCommand(p, cmd) {
			return driver.CommandSign
		}
		if p.x25519Agreement && cmd.P1 == piv.AlgX25519 && cmd.P2 != byte(piv.SlotManagement) && !cmd.Proprietary {
			return driver.CommandKeyAgreement
		}
		if cmd.P2 == byte(piv.SlotManagement) && (cmd.P1 == piv.AlgAES128 || nativeManagement) {
			switch driver.AuthStep(cmd.Data) {
			case 0x81:
				return driver.CommandGAChallenge
			case 0x82:
				return driver.CommandGAResponse
			}
		}
	case 0xf6:
		if nativeManagement && cmd.P1 == 0xff {
			return driver.CommandDeleteKey
		}
	case 0xff:
		if nativeManagement && cmd.P1 == 0xff {
			return driver.CommandSetManagementKey
		}
	}
	return fallback
}
