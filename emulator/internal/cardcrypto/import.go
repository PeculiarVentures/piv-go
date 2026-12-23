package cardcrypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"math/big"
)

// ImportP256 parses the fixed-width SEC 1 scalar used in the PIV import APDU.
func ImportP256(scalar []byte) (Key, error) {
	return ImportECDSA(ECDSAP256, scalar)
}

// ImportECDSA parses a fixed-width SEC 1 scalar for the selected emulator curve.
func ImportECDSA(algorithm Algorithm, scalar []byte) (Key, error) {
	curve := algorithm.ecdsaCurve()
	if curve == nil {
		return Key{}, errors.New("unsupported ECDSA import algorithm")
	}
	private, err := ecdsa.ParseRawPrivateKey(curve, scalar)
	if err != nil {
		return Key{}, errors.New("invalid ECDSA private scalar")
	}
	return Key{private: private}, nil
}

// ImportEd25519 expands a fixed-width Ed25519 seed into a signing key.
func ImportEd25519(seed []byte) (Key, error) {
	if len(seed) != ed25519.SeedSize {
		return Key{}, errors.New("invalid Ed25519 seed")
	}
	return Key{private: ed25519.NewKeyFromSeed(seed)}, nil
}

// ImportX25519 restores an X25519 key from its 32-byte private value.
func ImportX25519(raw []byte) (Key, error) {
	private, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return Key{}, errors.New("invalid X25519 private key")
	}
	return Key{private: private}, nil
}

const rsaImportExponent = 65537

// ImportRSACRT reconstructs an RSA key from p, q, dP, dQ, and qInv, in that order.
func ImportRSACRT(algorithm Algorithm, parts [5][]byte) (Key, error) {
	invalid := errors.New("invalid RSA import parameters")
	width := algorithm.rsaBits() / 8
	if width == 0 {
		return Key{}, invalid
	}
	for _, part := range parts {
		if len(part) != width/2 {
			return Key{}, invalid
		}
	}
	p := new(big.Int).SetBytes(parts[0])
	q := new(big.Int).SetBytes(parts[1])
	n := new(big.Int).Mul(p, q)
	if (n.BitLen()+7)/8 != width || p.Cmp(q) == 0 || !p.ProbablyPrime(32) || !q.ProbablyPrime(32) {
		return Key{}, invalid
	}
	one := big.NewInt(1)
	pMinusOne := new(big.Int).Sub(p, one)
	qMinusOne := new(big.Int).Sub(q, one)
	phi := new(big.Int).Mul(pMinusOne, qMinusOne)
	d := new(big.Int).ModInverse(big.NewInt(rsaImportExponent), phi)
	if d == nil {
		return Key{}, invalid
	}
	private := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: n, E: rsaImportExponent},
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	private.Precompute()
	if err := private.Validate(); err != nil {
		return Key{}, invalid
	}
	for i, value := range []*big.Int{private.Precomputed.Dp, private.Precomputed.Dq, private.Precomputed.Qinv} {
		if value == nil || value.Cmp(new(big.Int).SetBytes(parts[i+2])) != 0 {
			return Key{}, invalid
		}
	}
	return Key{private: private}, nil
}
