package cardcrypto

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
)

// ErrInvalidRSARepresentative indicates an incorrect width or a value outside the modulus.
var ErrInvalidRSARepresentative = errors.New("invalid RSA representative")

// Sign signs a prepared RSA or ECDSA digest or a pure Ed25519 message.
// Use a crypto.Hash for RSA PKCS #1 v1.5 or *rsa.PSSOptions for RSA-PSS.
// ECDSA returns an ASN.1 DER signature. It accepts nil or crypto.Hash(0) for a
// prepared digest, or a crypto.Hash identifying a digest of the corresponding size.
// Pure Ed25519 accepts nil, crypto.Hash(0), or empty *ed25519.Options.
func (k Key) Sign(input []byte, opts crypto.SignerOpts) ([]byte, error) {
	switch private := k.private.(type) {
	case *rsa.PrivateKey:
		return signRSA(private, input, opts)
	case *ecdsa.PrivateKey:
		return signECDSA(private, input, opts)
	case ed25519.PrivateKey:
		if !pureEd25519Options(opts) {
			return nil, errors.New("unsupported Ed25519 signing options")
		}
		return ed25519.Sign(private, input), nil
	case *ecdh.PrivateKey:
		return nil, errors.New("X25519 does not support signing")
	default:
		return nil, errors.New("missing signing key")
	}
}

// ApplyRSARepresentative applies the RSA private operation to a modulus-width,
// already encoded message representative. It returns a modulus-width signature.
// This operation uses variable-time arithmetic and is only for synthetic emulator keys.
func (k Key) ApplyRSARepresentative(input []byte) ([]byte, error) {
	private, ok := k.private.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("RSA representative requires an RSA key")
	}
	width := private.Size()
	if len(input) != width {
		return nil, ErrInvalidRSARepresentative
	}
	representative := new(big.Int).SetBytes(input)
	if representative.Cmp(private.N) >= 0 {
		return nil, ErrInvalidRSARepresentative
	}
	signature := new(big.Int).Exp(representative, private.D, private.N)
	return signature.FillBytes(make([]byte, width)), nil
}

func signRSA(private *rsa.PrivateKey, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	switch opts := opts.(type) {
	case crypto.Hash:
		if !opts.Available() {
			return nil, errors.New("unsupported RSA PKCS #1 v1.5 hash")
		}
		return rsa.SignPKCS1v15(rand.Reader, private, opts, digest)
	case *rsa.PSSOptions:
		if opts == nil || !opts.Hash.Available() {
			return nil, errors.New("unsupported RSA-PSS hash")
		}
		// EMSA-PSS uses one fewer bit than the modulus. Reject an explicit
		// salt length that cannot fit before crypto/rsa allocates the salt.
		encodedLen := (private.N.BitLen() - 1 + 7) / 8
		if opts.SaltLength > 0 && opts.SaltLength > encodedLen-opts.Hash.Size()-2 {
			return nil, rsa.ErrMessageTooLong
		}
		return rsa.SignPSS(rand.Reader, private, opts.Hash, digest, opts)
	default:
		return nil, errors.New("unsupported RSA signing options")
	}
}

func signECDSA(private *ecdsa.PrivateKey, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if len(digest) == 0 {
		return nil, errors.New("missing ECDSA digest")
	}
	if opts != nil {
		hash, ok := opts.(crypto.Hash)
		if !ok || hash != 0 && (!hash.Available() || len(digest) != hash.Size()) {
			return nil, errors.New("invalid ECDSA signing options or digest size")
		}
	}
	return ecdsa.SignASN1(rand.Reader, private, digest)
}

func pureEd25519Options(opts crypto.SignerOpts) bool {
	switch opts := opts.(type) {
	case nil:
		return true
	case crypto.Hash:
		return opts == 0
	case *ed25519.Options:
		return opts != nil && *opts == (ed25519.Options{})
	default:
		return false
	}
}
