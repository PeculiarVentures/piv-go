package cardcrypto

import (
	"crypto/ecdsa"
	"errors"
)

// ErrInvalidECDHPeer indicates an invalid uncompressed SEC 1 point for the slot curve.
var ErrInvalidECDHPeer = errors.New("invalid ECDH peer public key")

// AgreeECDH derives the shared secret of an ECDSA key and a SEC 1 peer point.
func (k Key) AgreeECDH(peer []byte) ([]byte, error) {
	private, ok := k.private.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("ECDH requires an ECDSA key")
	}
	local, err := private.ECDH()
	if err != nil {
		return nil, errors.New("invalid ECDH private key")
	}
	public, err := local.Curve().NewPublicKey(peer)
	if err != nil {
		return nil, ErrInvalidECDHPeer
	}
	return local.ECDH(public)
}
