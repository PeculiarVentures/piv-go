package cardcrypto_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
)

func TestKeyRoundTrip(t *testing.T) {
	tests := []struct {
		algorithm cardcrypto.Algorithm
		mismatch  cardcrypto.Algorithm
		rsaBits   int
		curve     elliptic.Curve
	}{
		{algorithm: cardcrypto.RSA1024, mismatch: cardcrypto.RSA2048, rsaBits: 1024},
		{algorithm: cardcrypto.RSA2048, mismatch: cardcrypto.RSA1024, rsaBits: 2048},
		{algorithm: cardcrypto.RSA3072, mismatch: cardcrypto.RSA2048, rsaBits: 3072},
		{algorithm: cardcrypto.RSA4096, mismatch: cardcrypto.RSA3072, rsaBits: 4096},
		{algorithm: cardcrypto.ECDSAP256, mismatch: cardcrypto.ECDSAP384, curve: elliptic.P256()},
		{algorithm: cardcrypto.ECDSAP384, mismatch: cardcrypto.ECDSAP521, curve: elliptic.P384()},
		{algorithm: cardcrypto.ECDSAP521, mismatch: cardcrypto.ECDSAP256, curve: elliptic.P521()},
		{algorithm: cardcrypto.Ed25519, mismatch: cardcrypto.X25519},
		{algorithm: cardcrypto.X25519, mismatch: cardcrypto.Ed25519},
	}
	for _, test := range tests {
		t.Run(string(test.algorithm), func(t *testing.T) {
			key := generate(t, test.algorithm)
			public := key.Public()
			switch {
			case test.rsaBits != 0:
				if pub, ok := public.(*rsa.PublicKey); !ok || pub.N.BitLen() != test.rsaBits {
					t.Fatalf("want %d-bit RSA public key, got %T", test.rsaBits, public)
				}
			case test.curve != nil:
				if pub, ok := public.(*ecdsa.PublicKey); !ok || pub.Curve != test.curve {
					t.Fatalf("want %s public key, got %T", test.curve.Params().Name, public)
				}
			case test.algorithm == cardcrypto.Ed25519:
				if pub, ok := public.(ed25519.PublicKey); !ok || len(pub) != ed25519.PublicKeySize {
					t.Fatalf("want Ed25519 public key, got %T", public)
				}
			case test.algorithm == cardcrypto.X25519:
				if pub, ok := public.(*ecdh.PublicKey); !ok || pub.Curve() != ecdh.X25519() {
					t.Fatalf("want X25519 public key, got %T", public)
				}
			}
			der := encode(t, key)
			restored, err := cardcrypto.ParsePKCS8(test.algorithm, der)
			if err != nil {
				t.Fatal(err)
			}
			if !public.(interface{ Equal(crypto.PublicKey) bool }).Equal(restored.Public()) {
				t.Fatal("restored key has a different public key")
			}
			verifySigning(t, key, public)
			verifySigning(t, restored, public)
			if invalid, err := cardcrypto.ParsePKCS8(test.mismatch, der); err == nil || invalid.Public() != nil {
				t.Fatal("restored a key with mismatched algorithm parameters")
			}
		})
	}
}

func TestParsePKCS8RejectsInvalidData(t *testing.T) {
	key := generate(t, cardcrypto.ECDSAP256)
	der := encode(t, key)
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	corrupted := bytes.Clone(der)
	// The saved ECDSA public point ends the snapshot encoding. Go computes
	// the point again from the scalar and ignores the encoded point.
	corrupted[len(corrupted)-1] ^= 1
	for name, input := range map[string][]byte{
		"empty":         nil,
		"public key":    public,
		"truncated":     der[:len(der)-1],
		"trailing data": append(bytes.Clone(der), 0),
		"corrupt point": corrupted,
	} {
		t.Run(name, func(t *testing.T) {
			if invalid, err := cardcrypto.ParsePKCS8(cardcrypto.ECDSAP256, input); err == nil || invalid.Public() != nil {
				t.Fatal("restored invalid key")
			}
		})
	}
	for _, algorithm := range []cardcrypto.Algorithm{"", "unknown", cardcrypto.RSA1024} {
		if invalid, err := cardcrypto.ParsePKCS8(algorithm, der); err == nil || invalid.Public() != nil {
			t.Fatalf("restored key as %q", algorithm)
		}
	}
}

func TestKeyRemainsOpaque(t *testing.T) {
	if key, err := cardcrypto.Generate("unknown"); err == nil || key.Public() != nil {
		t.Fatal("generated an unsupported key")
	}
	var empty cardcrypto.Key
	if der, err := empty.MarshalPKCS8(); err == nil || der != nil {
		t.Fatal("encoded an empty key")
	}
	if sig, err := empty.Sign(nil, nil); err == nil || sig != nil {
		t.Fatal("signed with an empty key")
	}

	rsaKey := generate(t, cardcrypto.RSA1024)
	ecKey := generate(t, cardcrypto.ECDSAP256)
	edKey := generate(t, cardcrypto.Ed25519)
	for _, key := range []cardcrypto.Key{rsaKey, ecKey, edKey} {
		for _, format := range []string{"%v", "%#v", "%+v", "%x"} {
			if fmt.Sprintf(format, key) != "cardcrypto.Key(redacted)" {
				t.Fatal("format exposed key internals")
			}
		}
		public := key.Public()
		switch copy := key.Public().(type) {
		case *rsa.PublicKey:
			copy.N.SetInt64(1)
		case *ecdsa.PublicKey:
			copy.X.SetInt64(1)
			copy.Y.SetInt64(1)
		case ed25519.PublicKey:
			copy[0] ^= 1
		}
		verifySigning(t, key, public)
	}
}

func TestSignRejectsInvalidOptions(t *testing.T) {
	rsaKey := generate(t, cardcrypto.RSA1024)
	ecKey := generate(t, cardcrypto.ECDSAP256)
	edKey := generate(t, cardcrypto.Ed25519)
	digest := sha256.Sum256([]byte("synthetic signing input"))
	for _, test := range []struct {
		name  string
		key   cardcrypto.Key
		input []byte
		opts  crypto.SignerOpts
	}{
		{"rsa missing options", rsaKey, digest[:], nil},
		{"rsa hash zero", rsaKey, digest[:], crypto.Hash(0)},
		{"rsa unknown hash", rsaKey, digest[:], crypto.Hash(65535)},
		{"rsa wrong digest size", rsaKey, digest[:1], crypto.SHA256},
		{"pss missing options", rsaKey, digest[:], (*rsa.PSSOptions)(nil)},
		{"pss missing hash", rsaKey, digest[:], &rsa.PSSOptions{}},
		{"pss wrong digest size", rsaKey, digest[:1], &rsa.PSSOptions{Hash: crypto.SHA256}},
		{"pss invalid salt length", rsaKey, digest[:], &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: -2}},
		{"ecdsa empty digest", ecKey, nil, nil},
		{"ecdsa wrong digest size", ecKey, digest[:1], crypto.SHA256},
		{"ecdsa pss options", ecKey, digest[:], &rsa.PSSOptions{Hash: crypto.SHA256}},
		{"ed25519 prehash", edKey, digest[:], crypto.SHA512},
		{"ed25519 context", edKey, digest[:], &ed25519.Options{Context: "context"}},
		{"ed25519 missing options", edKey, digest[:], (*ed25519.Options)(nil)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if sig, err := test.key.Sign(test.input, test.opts); err == nil || sig != nil {
				t.Fatal("signed with invalid options")
			}
		})
	}
}

func TestPSSSaltLength(t *testing.T) {
	key := generate(t, cardcrypto.RSA1024)
	public := key.Public().(*rsa.PublicKey)
	digest := sha256.Sum256([]byte("synthetic signing input"))
	const maxSaltLength = 128 - sha256.Size - 2
	for _, valid := range []struct {
		name   string
		length int
	}{
		{"maximum", maxSaltLength},
		{"auto", rsa.PSSSaltLengthAuto},
		{"equals hash", rsa.PSSSaltLengthEqualsHash},
	} {
		t.Run(valid.name, func(t *testing.T) {
			opts := &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: valid.length}
			signature := sign(t, key, digest[:], opts)
			if err := rsa.VerifyPSS(public, opts.Hash, digest[:], signature, opts); err != nil {
				t.Fatalf("verify PSS: %v", err)
			}
		})
	}
	for _, length := range []int{maxSaltLength + 1, math.MaxInt} {
		opts := &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: length}
		if sig, err := key.Sign(digest[:], opts); !errors.Is(err, rsa.ErrMessageTooLong) || sig != nil {
			t.Fatalf("PSS salt length %d returned %d signature bytes and err %v", length, len(sig), err)
		}
	}
}

func verifySigning(t *testing.T, key cardcrypto.Key, public crypto.PublicKey) {
	t.Helper()
	message := []byte("synthetic message\x00\xff")
	digest := sha256.Sum256(message)
	switch public := public.(type) {
	case *rsa.PublicKey:
		signature := sign(t, key, digest[:], crypto.SHA256)
		if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature); err != nil {
			t.Fatalf("verify PKCS #1 v1.5: %v", err)
		}
		verifyRSARepresentative(t, key, public, signature)
		opts := &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash}
		signature = sign(t, key, digest[:], opts)
		if err := rsa.VerifyPSS(public, crypto.SHA256, digest[:], signature, opts); err != nil {
			t.Fatalf("verify PSS: %v", err)
		}
		verifyRSARepresentative(t, key, public, signature)
	case *ecdsa.PublicKey:
		signature := sign(t, key, digest[:], nil)
		if !ecdsa.VerifyASN1(public, digest[:], signature) {
			t.Fatal("verify DER ECDSA signature over the provided digest")
		}
	case ed25519.PublicKey:
		signature := sign(t, key, message, crypto.Hash(0))
		if !ed25519.Verify(public, message, signature) {
			t.Fatal("verify Ed25519 signature over the exact message")
		}
		if !ed25519.Verify(public, nil, sign(t, key, nil, nil)) {
			t.Fatal("verify Ed25519 signature over an empty message")
		}
	case *ecdh.PublicKey:
		if sig, err := key.Sign(digest[:], nil); err == nil || sig != nil {
			t.Fatal("X25519 signed a digest")
		}
	default:
		t.Fatalf("unexpected public key type: %T", public)
	}
}

func generate(t *testing.T, algorithm cardcrypto.Algorithm) cardcrypto.Key {
	t.Helper()
	key, err := cardcrypto.Generate(algorithm)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func encode(t *testing.T, key cardcrypto.Key) []byte {
	t.Helper()
	der, err := key.MarshalPKCS8()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func sign(t *testing.T, key cardcrypto.Key, input []byte, opts crypto.SignerOpts) []byte {
	t.Helper()
	signature, err := key.Sign(input, opts)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}
