// Package yubikey models YubiKey-specific applets and PIV commands.
package yubikey

import (
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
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
		if (route.Class == driver.CommandVerify || route.Class == driver.CommandResetRetry) && resetBlockingCommand(cmd) {
			route.Run = blockResetCredential
		}
		if len(p.AttestationAlgorithms) != 0 && route.Class == driver.CommandGetData {
			selector, _, ok := driver.ParseSelector(cmd.Data, 0x5c)
			address := driver.AppletAddress(common, profile.PIV, profile.PIVData, selector)
			if binding, bound := common.Binding(address); ok && bound && binding.Property == "attestation-certificate" {
				route.Run = readAttestationCertificate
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
