package sim

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/subtle"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const yubiKeyFactoryManagementKey = "\x01\x02\x03\x04\x05\x06\x07\x08" +
	"\x01\x02\x03\x04\x05\x06\x07\x08" + "\x01\x02\x03\x04\x05\x06\x07\x08"

func yubiKeyAuthenticateManagement(state *profile.State, session *cardSession, challenge *[]byte, cmd apdu.Command) (modelResponse, error) {
	pending := *challenge
	*challenge = nil
	session.mgm = false
	if cmd.P1 != state.ManagementAlgorithm {
		return responseStatus(iso7816.SwIncorrectP1P2), nil
	}

	var block cipher.Block
	var err error
	if state.ManagementAlgorithm == piv.Alg3DES {
		block, err = des.NewTripleDESCipher(state.ManagementKey)
	} else {
		block, err = aes.NewCipher(state.ManagementKey)
	}
	if err != nil {
		return modelResponse{}, err
	}

	step, value := fusionAuthValue(cmd.Data)
	size := block.BlockSize()
	switch {
	case step == 0x81 && len(value) == 0:
		fresh := make([]byte, size)
		if _, err := rand.Read(fresh); err != nil {
			return modelResponse{}, err
		}
		*challenge = fresh
		data := iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x81, fresh))
		return modelResponse{Data: data, SW: swOK}, nil
	case step != 0x82 || len(value) != size:
		return responseStatus(swWrongData), nil
	case len(pending) != size:
		return responseStatus(swConditions), nil
	}

	var expected [aes.BlockSize]byte
	block.Encrypt(expected[:size], pending)
	if subtle.ConstantTimeCompare(value, expected[:size]) != 1 {
		return responseStatus(swSecurityStatus), nil
	}
	session.mgm = true
	return responseStatus(swOK), nil
}

func yubiKeySetManagementKey(state *profile.State, session *cardSession, challenge *[]byte, cmd apdu.Command) (modelResponse, error) {
	if cmd.P2 != 0xff {
		return responseStatus(iso7816.SwIncorrectP1P2), nil
	}
	if !session.mgm {
		return responseStatus(swSecurityStatus), nil
	}
	if cmd.HasLe || len(cmd.Data) == 0 {
		return responseStatus(swWrongLength), nil
	}
	algorithm := cmd.Data[0]
	size := profile.ManagementKeySize(algorithm)
	key, ok := profile.FixedTLV(cmd.Data[1:], byte(piv.SlotManagement))
	if !ok || size == 0 || len(key) != size {
		return responseStatus(swWrongData), nil
	}

	state.ManagementAlgorithm = algorithm
	state.ManagementKey = bytes.Clone(key)
	session.mgm = false
	*challenge = nil
	return responseStatus(swOK), nil
}

func yubiKeyManagementMetadata(state *profile.State) modelResponse {
	defaultFlag := byte(subtle.ConstantTimeCompare(state.ManagementKey, []byte(yubiKeyFactoryManagementKey)))
	return modelResponse{
		Data:     []byte{0x01, 0x01, state.ManagementAlgorithm, 0x02, 0x02, piv.PinPolicyDefault, piv.TouchPolicyNever, 0x05, 0x01, defaultFlag},
		SW:       swOK,
		Selector: "9B",
	}
}
