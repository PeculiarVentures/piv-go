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

func authenticateManagement(state *profile.State, session *driver.Session, challenge *[]byte, cmd apdu.Command) (driver.Reply, error) {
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

	var expected [aes.BlockSize]byte
	block.Encrypt(expected[:size], pending)
	if subtle.ConstantTimeCompare(value, expected[:size]) != 1 {
		return driver.Status(driver.SWSecurityStatus), nil
	}
	session.MGM = true
	return driver.Status(driver.SWOK), nil
}

func setManagementKey(state *profile.State, session *driver.Session, challenge *[]byte, cmd apdu.Command) (driver.Reply, error) {
	if cmd.P2 != 0xff {
		return driver.Status(iso7816.SwIncorrectP1P2), nil
	}
	if !session.MGM {
		return driver.Status(driver.SWSecurityStatus), nil
	}
	if cmd.HasLe || len(cmd.Data) == 0 {
		return driver.Status(driver.SWWrongLength), nil
	}
	algorithm := cmd.Data[0]
	size := profile.ManagementKeySize(algorithm)
	key, ok := profile.FixedTLV(cmd.Data[1:], byte(piv.SlotManagement))
	if !ok || size == 0 || len(key) != size {
		return driver.Status(driver.SWWrongData), nil
	}

	state.ManagementAlgorithm = algorithm
	state.ManagementKey = bytes.Clone(key)
	session.MGM = false
	*challenge = nil
	return driver.Status(driver.SWOK), nil
}

func managementMetadata(factory []byte, state *profile.State) driver.Reply {
	defaultFlag := byte(subtle.ConstantTimeCompare(state.ManagementKey, factory))
	return driver.Reply{
		Data:     []byte{0x01, 0x01, state.ManagementAlgorithm, 0x02, 0x02, piv.PinPolicyDefault, piv.TouchPolicyNever, 0x05, 0x01, defaultFlag},
		SW:       driver.SWOK,
		Selector: "9B",
	}
}
