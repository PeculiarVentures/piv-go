package cardcrypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"errors"
)

// ErrInvalidECDHPeer indicates an invalid public key for the slot curve.
var ErrInvalidECDHPeer = errors.New("invalid ECDH peer public key")

// AgreeECDH derives a shared secret from an ECDSA key and a SEC 1 peer point,
// or from an X25519 key and a raw X25519 public value.
func (k Key) AgreeECDH(peer []byte) ([]byte, error) {
	var local *ecdh.PrivateKey
	switch private := k.private.(type) {
	case *ecdsa.PrivateKey:
		var err error
		local, err = private.ECDH()
		if err != nil {
			return nil, errors.New("invalid ECDH private key")
		}
	case *ecdh.PrivateKey:
		local = private
	default:
		return nil, errors.New("ECDH requires an ECDSA or X25519 key")
	}
	public, err := local.Curve().NewPublicKey(peer)
	if err != nil {
		return nil, ErrInvalidECDHPeer
	}
	secret, err := local.ECDH(public)
	if err != nil {
		return nil, ErrInvalidECDHPeer
	}
	return secret, nil
}
