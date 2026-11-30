//go:build go1.27

package internal

import (
	"crypto"
	"crypto/mldsa"
)

// IsNativeMLDSAPublicKey reports whether crypto/x509 exposed a native ML-DSA key.
func IsNativeMLDSAPublicKey(key crypto.PublicKey) bool {
	_, ok := key.(*mldsa.PublicKey)
	return ok
}
