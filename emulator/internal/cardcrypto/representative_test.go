package cardcrypto_test

import (
	"bytes"
	"crypto/rsa"
	"errors"
	"math/big"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
)

func TestRSARepresentativeValidation(t *testing.T) {
	key := generate(t, cardcrypto.RSA1024)
	public := key.Public().(*rsa.PublicKey)
	width := public.Size()
	for _, value := range []byte{0, 1} {
		input := make([]byte, width)
		input[width-1] = value
		got, err := key.ApplyRSARepresentative(input)
		if err != nil || !bytes.Equal(got, input) {
			t.Fatalf("representative %d did not preserve the modulus width: %v", value, err)
		}
	}
	aboveModulus := new(big.Int).Add(public.N, big.NewInt(1))
	for _, test := range []struct {
		name                      string
		key                       cardcrypto.Key
		input                     []byte
		wantInvalidRepresentative bool
	}{
		{"short input", key, make([]byte, width-1), true},
		{"long input", key, make([]byte, width+1), true},
		{"equal to modulus", key, public.N.FillBytes(make([]byte, width)), true},
		{"above modulus", key, aboveModulus.FillBytes(make([]byte, width)), true},
		{"ECDSA key", generate(t, cardcrypto.ECDSAP256), make([]byte, width), false},
		{"empty key", cardcrypto.Key{}, make([]byte, width), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			sig, err := test.key.ApplyRSARepresentative(test.input)
			if err == nil || sig != nil || errors.Is(err, cardcrypto.ErrInvalidRSARepresentative) != test.wantInvalidRepresentative {
				t.Fatalf("invalid RSA request returned %d signature bytes and err %v", len(sig), err)
			}
		})
	}
}

func verifyRSARepresentative(t *testing.T, key cardcrypto.Key, public *rsa.PublicKey, signature []byte) {
	t.Helper()
	// Recover the message representative from a signature produced by crypto/rsa
	// and check that applying the private operation yields that exact signature.
	integer := new(big.Int).SetBytes(signature)
	exponent := big.NewInt(int64(public.E))
	encoded := integer.Exp(integer, exponent, public.N).FillBytes(make([]byte, public.Size()))
	got, err := key.ApplyRSARepresentative(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, signature) {
		t.Fatal("RSA representative produced a different signature")
	}
}
