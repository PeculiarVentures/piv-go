//go:build go1.27

package piv

import (
	"bytes"
	"crypto/mldsa"
	"crypto/x509"
	"fmt"
	"testing"
)

func TestNativeMLDSAPublicKeyInteroperability(t *testing.T) {
	for _, algorithm := range mldsaTestAlgorithms {
		t.Run(fmt.Sprintf("%02X", algorithm), func(t *testing.T) {
			der := mldsaLoadGolden(t, algorithm, "leaf")
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			native, ok := cert.PublicKey.(*mldsa.PublicKey)
			if !ok {
				t.Fatalf("X.509 public key = %T, want native ML-DSA", cert.PublicKey)
			}
			key, err := CertificatePublicKey(der)
			opaque, ok := key.(*OpaquePublicKey)
			if err != nil || !ok || opaque.Algorithm != algorithm || !bytes.Equal(opaque.Raw, native.Bytes()) {
				t.Fatalf("certificate public key = %T, %v", key, err)
			}
			if !PublicKeysEqual(native, opaque) || !PublicKeysEqual(opaque, native) || !PublicKeysEqual(native, native) {
				t.Fatal("matching ML-DSA keys must compare equal")
			}
			different := native.Bytes()
			different[0] ^= 1
			if PublicKeysEqual(native, &OpaquePublicKey{Algorithm: algorithm, Raw: different}) {
				t.Fatal("different raw ML-DSA keys compared equal")
			}
			if got, err := PublicKeyAlgorithm(native); got != algorithm || err != nil {
				t.Fatalf("native algorithm = %02X, %v, want %02X", got, err, algorithm)
			}
			encoded, err := EncodePublicKeyObject(algorithm, native)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := ParseManagedPublicKeyObject(encoded)
			if err != nil || !PublicKeysEqual(decoded, opaque) {
				t.Fatalf("managed key round trip = %T, %v", decoded, err)
			}
		})
	}

	for _, invalid := range []*mldsa.PublicKey{nil, {}} {
		if _, err := PublicKeyAlgorithm(invalid); err == nil || PublicKeysEqual(invalid, invalid) {
			t.Fatal("uninitialized native ML-DSA key was accepted")
		}
	}
}
