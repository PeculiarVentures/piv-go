//go:build go1.27

package piv

import (
	"crypto"
	"crypto/mldsa"
)

func nativeMLDSAPublicKey(key crypto.PublicKey) (byte, publicKeyEncoding, bool) {
	native, ok := key.(*mldsa.PublicKey)
	if !ok {
		return 0, nil, false
	}
	// Parameters and Bytes require a key initialized by crypto/mldsa.
	if native == nil || *native == (mldsa.PublicKey{}) {
		return 0, nil, true
	}
	switch native.Parameters() {
	case mldsa.MLDSA44():
		return AlgMLDSA44, native, true
	case mldsa.MLDSA65():
		return AlgMLDSA65, native, true
	case mldsa.MLDSA87():
		return AlgMLDSA87, native, true
	default:
		return 0, nil, true
	}
}
