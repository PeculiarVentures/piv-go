//go:build !go1.27

package piv

import "crypto"

func nativeMLDSAPublicKey(crypto.PublicKey) (byte, publicKeyEncoding, bool) {
	return 0, nil, false
}
