package fusion

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/subtle"
	"fmt"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func emptyVerify(cmd apdu.Command) bool {
	// A short Le of 00 is parsed as 256. Preserve the normal length checks
	// for credential presentations and for other encodings.
	return len(cmd.Data) == 0 && (!cmd.HasLe || (!cmd.Extended && cmd.Le == 256))
}

func (p modelDefinition) authenticate(x *driver.Exchange) (driver.Reply, error) {
	retry, session, challenge, cmd := &x.State.MGM, x.Session, x.Challenge, x.Command
	step, value := driver.AuthValue(cmd.Data)
	if step == 0x81 && len(value) == 0 {
		*challenge = nil
		if retry.Blocked {
			return driver.Status(p.MGM.BlockedSW), nil
		}
		*challenge = make([]byte, aes.BlockSize)
		if _, err := rand.Read(*challenge); err != nil {
			return driver.Reply{}, fmt.Errorf("generate emulator challenge: %w", err)
		}
		challengeResponse := iso7816.EncodeTLV(0x7c, iso7816.EncodeTLV(0x81, *challenge))
		return driver.Reply{Data: challengeResponse, SW: driver.SWOK}, nil
	}

	pending := *challenge
	*challenge = nil
	session.MGM = false
	vendor := vendorState(session)
	vendor.transaction.mgmAuthenticated = false
	defer func() { vendor.save(session) }()
	if step != 0x82 || len(value) != aes.BlockSize {
		return driver.Status(driver.SWWrongData), nil
	}
	if retry.Blocked {
		return driver.Status(p.MGM.BlockedSW), nil
	}
	if len(pending) != aes.BlockSize {
		return driver.Status(driver.SWConditions), nil
	}
	block, err := aes.NewCipher(retry.Value)
	if err != nil {
		return driver.Reply{}, err
	}
	var want [aes.BlockSize]byte
	block.Encrypt(want[:], pending)
	if subtle.ConstantTimeCompare(value, want[:]) != 1 {
		driver.UseAttempt(retry)
		return driver.Status(p.managementRejectedSW), nil
	}
	retry.Left = retry.Max
	session.MGM = true
	vendor.transaction.mgmAuthenticated = vendor.transaction.active
	return driver.Status(driver.SWOK), nil
}

func setManagementKey(retry *profile.Retry, session *driver.Session, challenge *[]byte, cmd apdu.Command, value []byte, joined bool) driver.Reply {
	resp := driver.Reply{SW: driver.SWSecurityStatus, Selector: "FF840B"}
	if !session.MGM {
		return resp
	}
	resp.SW = driver.SWWrongData
	if cmd.CLA != 0 || cmd.Extended || joined || (cmd.HasLe && cmd.Le != 256) {
		return resp
	}
	// The credential contains one 7F4A object with an AES-128 algorithm
	// identifier and exactly one key field.
	if len(value) < 2 || value[0] != 0x7f {
		return resp
	}
	inner, ok := profile.FixedTLV(value[1:], 0x4a)
	algorithm := []byte{0x80, 0x01, piv.AlgAES128}
	if !ok || !bytes.HasPrefix(inner, algorithm) {
		return resp
	}
	key, ok := profile.FixedTLV(inner[len(algorithm):], 0x90)
	if !ok || len(key) != profile.ManagementKeySize(piv.AlgAES128) {
		return resp
	}
	retry.Value = bytes.Clone(key)
	session.MGM = false
	vendor := vendorState(session)
	vendor.transaction.mgmAuthenticated = false
	vendor.save(session)
	*challenge = nil
	resp.SW = driver.SWOK
	return resp
}
