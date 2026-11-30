//go:build !go1.27

package internal

import "crypto"

// IsNativeMLDSAPublicKey reports whether crypto/x509 exposed a native ML-DSA key.
func IsNativeMLDSAPublicKey(crypto.PublicKey) bool {
	return false
}
