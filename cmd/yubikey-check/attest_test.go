package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/PeculiarVentures/piv-go/piv"
)

func TestDisposableCertificateContainsOwnedPublicKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := qualificationCertificate(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !piv.PublicKeysEqual(certificate.PublicKey, &key.PublicKey) {
		t.Fatal("certificate public key differs")
	}
	if certificate.Subject.CommonName != "piv-go qualification disposable certificate" {
		t.Fatal("unexpected disposable certificate identity")
	}
}
