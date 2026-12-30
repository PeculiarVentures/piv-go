package yubikey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/subtle"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const factoryManagementKey = "\x01\x02\x03\x04\x05\x06\x07\x08" +
	"\x01\x02\x03\x04\x05\x06\x07\x08" + "\x01\x02\x03\x04\x05\x06\x07\x08"

func authenticateManagement(p model, x *driver.Exchange) (driver.Reply, error) {
	state, session, challenge, cmd := x.State, x.Session, x.Challenge, x.Command
	if p.usesLegacyCrypto() && (cmd.P1 == piv.AlgAES128 || cmd.P1 == piv.AlgAES192 || cmd.P1 == piv.AlgAES256) {
		if p.ID == neoID {
			return driver.Status(0x6b00), nil
		}
		return driver.Status(driver.SWWrongData), nil
	}
	pending := *challenge
	*challenge = nil
	session.MGM = false
	if cmd.P1 != state.ManagementAlgorithm {
		return driver.Status(iso7816.SwIncorrectP1P2), nil
	}

	var block cipher.Block
	var err error
	if state.ManagementAlgorithm == piv.Alg3DES {
		block, err = des.NewTripleDESCipher(state.ManagementKey)
	} else {
		block, err = aes.NewCipher(state.ManagementKey)
	}
	if err != nil {
		return driver.Reply{}, err
	}

	step, value := driver.AuthValue(cmd.Data)
	size := block.BlockSize()
	switch {
	case step == 0x81 && len(value) == 0:
		fresh := make([]byte, size)
		if _, err := rand.Read(fresh); err != nil {
			return driver.Reply{}, err
		}
		*challenge = fresh
		data := iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x81, fresh))
		return driver.Reply{Data: data, SW: driver.SWOK}, nil
	case step != 0x82 || len(value) != size:
		return driver.Status(driver.SWWrongData), nil
	case len(pending) != size:
		return driver.Status(driver.SWConditions), nil
	}

	if state.ManagementTouchPolicy == piv.TouchPolicyAlways &&
		(x.Touch == nil || !x.Touch(driver.TouchRequest{Reference: byte(piv.SlotManagement), Policy: piv.TouchPolicyAlways})) {
		return driver.Status(driver.SWSecurityStatus), nil
	}
	var expected [aes.BlockSize]byte
	block.Encrypt(expected[:size], pending)
	if subtle.ConstantTimeCompare(value, expected[:size]) != 1 {
		return driver.Status(driver.SWSecurityStatus), nil
	}
	session.MGM = true
	return driver.Status(driver.SWOK), nil
}

func setManagementKey(p model, state *profile.State, session *driver.Session, challenge *[]byte, cmd apdu.Command) (driver.Reply, error) {
	legacy := p.usesLegacyCrypto()
	touchRequired := p.supportsManagementTouch() && cmd.P2 == 0xfe
	validPolicy := cmd.P2 == 0xff || touchRequired
	if !legacy {
		if !validPolicy {
			return driver.Status(iso7816.SwIncorrectP1P2), nil
		}
		if !session.MGM {
			return driver.Status(driver.SWSecurityStatus), nil
		}
		if cmd.HasLe || len(cmd.Data) == 0 {
			return driver.Status(driver.SWWrongLength), nil
		}
	} else if !validPolicy || len(cmd.Data) == 0 {
		return driver.Status(driver.SWWrongData), nil
	}
	algorithm := cmd.Data[0]
	size := profile.ManagementKeySize(algorithm)
	key, ok := profile.FixedTLV(cmd.Data[1:], byte(piv.SlotManagement))
	if !ok || size == 0 || len(key) != size || legacy && algorithm != piv.Alg3DES {
		return driver.Status(driver.SWWrongData), nil
	}
	if !session.MGM {
		return driver.Status(driver.SWSecurityStatus), nil
	}

	state.ManagementAlgorithm = algorithm
	state.ManagementKey = bytes.Clone(key)
	state.ManagementTouchPolicy = 0
	if touchRequired {
		state.ManagementTouchPolicy = piv.TouchPolicyAlways
	}
	if !legacy {
		session.MGM = false
	}
	*challenge = nil
	return driver.Status(driver.SWOK), nil
}

func (p model) supportsManagementTouch() bool {
	return p.ID == yubiKey4ID || p.ID == yubiKey543ID
}

func managementMetadata(p model, state *profile.State) driver.Reply {
	touchPolicy := piv.TouchPolicyNever
	var defaultFlag byte
	if state.ManagementTouchPolicy != 0 {
		touchPolicy = state.ManagementTouchPolicy
	} else if state.ManagementAlgorithm == p.ManagementAlgorithm {
		defaultFlag = byte(subtle.ConstantTimeCompare(state.ManagementKey, p.FactoryManagementKey))
	}
	return driver.Reply{
		Data:     []byte{0x01, 0x01, state.ManagementAlgorithm, 0x02, 0x02, piv.PinPolicyDefault, touchPolicy, 0x05, 0x01, defaultFlag},
		SW:       driver.SWOK,
		Selector: "9B",
	}
}
