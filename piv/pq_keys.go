package piv

import (
	"bytes"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// MLDSASeedLength is the FIPS 204 key generation seed size for all ML-DSA variants.
const MLDSASeedLength = 32

// ErrPrivateKeySeedRequired reports an expanded-only private key that cannot
// be imported into a card that requires the original seed.
var ErrPrivateKeySeedRequired = errors.New("piv: private key import requires the original seed")

var mlkemOIDs = [...]asn1.ObjectIdentifier{
	{2, 16, 840, 1, 101, 3, 4, 4, 1},
	{2, 16, 840, 1, 101, 3, 4, 4, 2},
	{2, 16, 840, 1, 101, 3, 4, 4, 3},
}

func pqOIDForAlgorithm(algorithm byte) (asn1.ObjectIdentifier, bool) {
	if IsMLKEMAlgorithm(algorithm) {
		return mlkemOIDs[algorithm-AlgMLKEM512], true
	}
	return MLDSAOIDForAlgorithm(algorithm)
}

func pqAlgorithmForOID(oid asn1.ObjectIdentifier) (byte, bool) {
	for i, candidate := range mlkemOIDs {
		if oid.Equal(candidate) {
			return AlgMLKEM512 + byte(i), true
		}
	}
	return MLDSAAlgorithmForOID(oid)
}

func mlkemScheme(algorithm byte) kem.Scheme {
	switch algorithm {
	case AlgMLKEM512:
		return mlkem512.Scheme()
	case AlgMLKEM768:
		return mlkem768.Scheme()
	case AlgMLKEM1024:
		return mlkem1024.Scheme()
	default:
		return nil
	}
}

func mldsaScheme(algorithm byte) sign.Scheme {
	switch algorithm {
	case AlgMLDSA44:
		return mldsa44.Scheme()
	case AlgMLDSA65:
		return mldsa65.Scheme()
	case AlgMLDSA87:
		return mldsa87.Scheme()
	default:
		return nil
	}
}

func validatePQPublicKey(algorithm byte, raw []byte) error {
	want, ok := yubiKey6PublicKeyLength(algorithm)
	if !ok || len(raw) != want {
		return fmt.Errorf("piv: invalid public key length %d for algorithm 0x%02X", len(raw), algorithm)
	}
	if scheme := mlkemScheme(algorithm); scheme != nil {
		// FIPS 203 requires a canonical encoding of the coefficients.
		if _, err := scheme.UnmarshalBinaryPublicKey(raw); err != nil {
			return fmt.Errorf("piv: invalid ML-KEM public key: %w", err)
		}
	}
	return nil
}

// MLDSAPublicKeyFromSeed derives the raw verification key from a FIPS 204 seed.
func MLDSAPublicKeyFromSeed(algorithm byte, seed []byte) ([]byte, error) {
	scheme := mldsaScheme(algorithm)
	if scheme == nil || len(seed) != MLDSASeedLength {
		return nil, fmt.Errorf("piv: invalid %d-byte ML-DSA seed for algorithm 0x%02X", len(seed), algorithm)
	}
	public, _ := scheme.DeriveKey(seed)
	return public.MarshalBinary()
}

type pqPrivateKeyInfo struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes []pqPrivateKeyAttribute `asn1:"optional,tag:0,set"`
	PublicKey  asn1.BitString          `asn1:"optional,tag:1"`
}

type pqPrivateKeyAttribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

// ParsePQPKCS8PrivateKey parses an unencrypted DER PKCS #8 ML-DSA or ML-KEM
// key per RFC 9881 or RFC 9935. It returns the seed expected by the card.
// Any expanded key or public key included alongside the seed is checked
// against the material derived from that seed.
func ParsePQPKCS8PrivateKey(der []byte) (*OpaquePrivateKey, error) {
	var info pqPrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	defer clear(info.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("piv: parse PKCS #8 private key: %w", err)
	}
	hasPublic := info.PublicKey.Bytes != nil
	expectedVersion := 0
	if hasPublic {
		expectedVersion = 1
	}
	encoded, err := asn1.Marshal(info)
	defer clear(encoded)
	if err != nil || len(rest) != 0 || !bytes.Equal(encoded, der) || info.Version != expectedVersion {
		return nil, fmt.Errorf("piv: malformed PKCS #8 private key")
	}
	algorithm, ok := pqAlgorithmForOID(info.Algorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("piv: unsupported PKCS #8 algorithm %s", info.Algorithm.Algorithm)
	}
	if len(info.Algorithm.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("piv: PKCS #8 parameters must be absent for %s", info.Algorithm.Algorithm)
	}
	seedLength, expandedLength := MLDSASeedLength, 0
	if scheme := mlkemScheme(algorithm); scheme != nil {
		seedLength, expandedLength = MLKEMSeedLength, scheme.PrivateKeySize()
	} else {
		expandedLength = mldsaScheme(algorithm).PrivateKeySize()
	}
	seed, expanded, err := parsePQPrivateKey(info.PrivateKey, seedLength, expandedLength)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	defer clear(expanded)
	if expanded != nil || hasPublic {
		if err := validatePQPrivateKey(algorithm, seed, expanded, info.PublicKey); err != nil {
			return nil, err
		}
	}
	return &OpaquePrivateKey{Algorithm: algorithm, Raw: append([]byte(nil), seed...)}, nil
}

func parsePQPrivateKey(der []byte, seedLength, expandedLength int) ([]byte, []byte, error) {
	var value asn1.RawValue
	rest, err := asn1.Unmarshal(der, &value)
	if err != nil || len(rest) != 0 {
		return nil, nil, fmt.Errorf("piv: malformed post-quantum private key")
	}
	switch {
	case value.Class == asn1.ClassContextSpecific && value.Tag == 0 && !value.IsCompound && len(value.Bytes) == seedLength:
		return value.Bytes, nil, nil
	case value.Class == asn1.ClassUniversal && value.Tag == asn1.TagOctetString && !value.IsCompound && len(value.Bytes) == expandedLength:
		return nil, nil, ErrPrivateKeySeedRequired
	case value.Class == asn1.ClassUniversal && value.Tag == asn1.TagSequence && value.IsCompound:
		var seed, expanded []byte
		rest, err := asn1.Unmarshal(value.Bytes, &seed)
		if err == nil && len(seed) == seedLength {
			rest, err = asn1.Unmarshal(rest, &expanded)
			if err == nil && len(rest) == 0 && len(expanded) == expandedLength {
				return seed, expanded, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("piv: invalid post-quantum private key encoding")
}

func validatePQPrivateKey(algorithm byte, seed, expanded []byte, public asn1.BitString) error {
	var pk, sk interface{ MarshalBinary() ([]byte, error) }
	if scheme := mlkemScheme(algorithm); scheme != nil {
		pk, sk = scheme.DeriveKeyPair(seed)
	} else {
		pk, sk = mldsaScheme(algorithm).DeriveKey(seed)
	}
	if expanded != nil {
		actual, err := sk.MarshalBinary()
		defer clear(actual)
		if err != nil || subtle.ConstantTimeCompare(actual, expanded) != 1 {
			return fmt.Errorf("piv: expanded private key does not match its seed")
		}
	}
	if public.Bytes != nil {
		actual, err := pk.MarshalBinary()
		if err != nil || public.BitLength != 8*len(public.Bytes) || !bytes.Equal(actual, public.Bytes) {
			return fmt.Errorf("piv: embedded public key does not match its seed")
		}
	}
	return nil
}
