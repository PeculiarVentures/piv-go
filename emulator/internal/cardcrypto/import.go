package cardcrypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
)

// ImportP256 parses the fixed-width SEC 1 scalar used in the PIV import APDU.
func ImportP256(scalar []byte) (Key, error) {
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return Key{}, errors.New("invalid P-256 private scalar")
	}
	return Key{private: private}, nil
}
