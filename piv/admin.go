package piv

import (
	"crypto"
	"crypto/aes"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
	"math/big"

	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/internal/credential"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

// AuthenticateManagementKey authenticates to the card using the provided
// management key. The algorithm is inferred from the key length.
// On a shared connection, use the scoped client from WithTransaction to
// keep the challenge and answer together.
func (c *Client) AuthenticateManagementKey(key []byte) error {
	algorithm, err := managementAlgorithmFromKey(key)
	if err != nil {
		return err
	}
	return c.AuthenticateManagementKeyWithAlgorithm(algorithm, key)
}

// AuthenticateManagementKeyWithAlgorithm authenticates to the card using the
// provided management key and explicit algorithm. The card may establish
// authentication or consume a retry.
// On a shared connection, use the scoped client from WithTransaction to
// keep the challenge and answer together.
func (c *Client) AuthenticateManagementKeyWithAlgorithm(algorithm byte, key []byte) error {
	block, err := managementCipher(algorithm, key)
	if err != nil {
		return fmt.Errorf("piv: management authenticate: %w", err)
	}

	request := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x81, nil))
	resp, err := c.defaultOperationStep(operation.Step{Role: operation.Present}).sendCommand(managementAuthenticateCommand(algorithm, request))
	if err != nil {
		return fmt.Errorf("piv: management authenticate: %w", err)
	}
	if err := resp.Err(); err != nil {
		return fmt.Errorf("piv: management authenticate: %w", err)
	}

	challenge, err := parseManagementChallenge(resp.Data)
	if err != nil {
		return fmt.Errorf("piv: management authenticate: %w", err)
	}
	if len(challenge) != block.BlockSize() {
		return fmt.Errorf("piv: management authenticate: challenge length %d does not match block size %d", len(challenge), block.BlockSize())
	}

	encrypted := make([]byte, len(challenge))
	block.Encrypt(encrypted, challenge)

	response := iso7816.EncodeTLV(0x7C, iso7816.EncodeTLV(0x82, encrypted))
	resp, initialStatus, err := c.defaultOperationStep(operation.Step{Role: operation.Present}).sendCommandWithInitialStatus(managementAuthenticateCommand(algorithm, response))
	if err != nil {
		return fmt.Errorf("piv: management authenticate: %w", err)
	}
	if err := resp.Err(); err != nil {
		err = fmt.Errorf("piv: management authenticate: %w", err)
		if initialStatus>>8 != 0x61 {
			return credential.WithManagementResponseStatus(initialStatus, err)
		}
		return err
	}

	return nil
}

// GenerateKeyPair generates an asymmetric key pair in the specified slot and
// returns the corresponding public key.
func (c *Client) GenerateKeyPair(slot Slot, algorithm byte) (crypto.PublicKey, error) {
	return c.GenerateKeyPairWithPolicies(slot, algorithm, PinPolicyDefault, TouchPolicyDefault)
}

// GenerateKeyPairWithPolicies generates an asymmetric key pair in the
// specified slot with YubiKey PIN/touch policy extensions and returns the
// corresponding public key. Default policies (0x00) omit the AA/AB tags, in
// which case the device applies its own default policies instead of preserving
// the slot's previous policies, producing a byte-for-byte standard GENERATE
// ASYMMETRIC KEY PAIR command. Policy values above 0x03 are rejected as
// unsupported.
func (c *Client) GenerateKeyPairWithPolicies(slot Slot, algorithm byte, pinPolicy byte, touchPolicy byte) (_ crypto.PublicKey, err error) {
	c, tracker := c.startOperation(OperationGenerateKey)
	defer func() { err = finishOperation(tracker, err) }()

	cmd, err := generateAsymmetricKeyPairWithPoliciesCommand(slot, algorithm, pinPolicy, touchPolicy)
	if err != nil {
		return nil, err
	}
	tracker.SetStage("write")
	c = c.defaultOperationStep(operation.Step{Stage: "write", Role: operation.Target, Slot: byte(slot)})
	resp, err := c.ExecuteChecked(cmd)
	if err != nil {
		return nil, fmt.Errorf("piv: generate key pair in slot %s: %w", slot, err)
	}

	tracker.SetStage("verification")
	publicKey, err := parseGeneratedPublicKey(algorithm, resp.Data)
	if err != nil {
		return nil, fmt.Errorf("piv: generate key pair in slot %s: %w", slot, err)
	}
	tracker.Confirm()
	return publicKey, nil
}

// ValidateKeyGeneration validates the command before any slot mutation.
func ValidateKeyGeneration(slot Slot, algorithm, pinPolicy, touchPolicy byte) error {
	switch algorithm {
	case AlgRSA1024, AlgRSA2048, AlgRSA3072, AlgRSA4096, AlgECCP256, AlgECCP384, AlgEd25519, AlgX25519, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87, AlgMLKEM512, AlgMLKEM768, AlgMLKEM1024:
	default:
		return fmt.Errorf("piv: unsupported key generation algorithm 0x%02X", algorithm)
	}
	_, err := generateAsymmetricKeyPairWithPoliciesCommand(slot, algorithm, pinPolicy, touchPolicy)
	return err
}

func managementAlgorithmFromKey(key []byte) (byte, error) {
	switch len(key) {
	case 16:
		return AlgAES128, nil
	case 24:
		return Alg3DES, nil
	case 32:
		return AlgAES256, nil
	default:
		return 0, fmt.Errorf("unsupported management key length %d", len(key))
	}
}

// ValidateManagementKey checks that an explicit algorithm and key can be used
// for management authentication, without communicating with a card.
func ValidateManagementKey(algorithm byte, key []byte) error {
	_, err := managementCipher(algorithm, key)
	return err
}

func managementCipher(algorithm byte, key []byte) (cipherBlock, error) {
	switch algorithm {
	case Alg3DES:
		if len(key) != 24 {
			return nil, fmt.Errorf("3DES management key must be 24 bytes, got %d", len(key))
		}
		return des.NewTripleDESCipher(key)
	case AlgAES128:
		if len(key) != 16 {
			return nil, fmt.Errorf("AES-128 management key must be 16 bytes, got %d", len(key))
		}
		return aes.NewCipher(key)
	case AlgAES192:
		if len(key) != 24 {
			return nil, fmt.Errorf("AES-192 management key must be 24 bytes, got %d", len(key))
		}
		return aes.NewCipher(key)
	case AlgAES256:
		if len(key) != 32 {
			return nil, fmt.Errorf("AES-256 management key must be 32 bytes, got %d", len(key))
		}
		return aes.NewCipher(key)
	default:
		return nil, fmt.Errorf("unsupported management algorithm 0x%02X", algorithm)
	}
}

type cipherBlock interface {
	BlockSize() int
	Encrypt(dst, src []byte)
}

func parseManagementChallenge(data []byte) ([]byte, error) {
	tlvs, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, fmt.Errorf("parse challenge response: %w", err)
	}
	authTLV := iso7816.FindTag(tlvs, 0x7C)
	if authTLV == nil {
		return nil, fmt.Errorf("auth response tag 0x7C not found")
	}

	innerTLVs, err := iso7816.ParseAllTLV(authTLV.Value)
	if err != nil {
		return nil, fmt.Errorf("parse auth template: %w", err)
	}

	challengeTLV := iso7816.FindTag(innerTLVs, 0x81)
	if challengeTLV == nil {
		challengeTLV = iso7816.FindTag(innerTLVs, 0x80)
	}
	if challengeTLV == nil {
		return nil, fmt.Errorf("challenge tag not found")
	}

	challenge := make([]byte, len(challengeTLV.Value))
	copy(challenge, challengeTLV.Value)
	return challenge, nil
}

func parseGeneratedPublicKey(algorithm byte, data []byte) (crypto.PublicKey, error) {
	tlvs, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, fmt.Errorf("parse key generation response: %w", err)
	}
	keyTLV := iso7816.FindTag(tlvs, 0x7F49)
	if keyTLV == nil {
		return nil, fmt.Errorf("public key tag 0x7F49 not found")
	}

	innerTLVs, err := iso7816.ParseAllTLV(keyTLV.Value)
	if err != nil {
		return nil, fmt.Errorf("parse public key template: %w", err)
	}

	switch algorithm {
	case AlgRSA1024, AlgRSA2048, AlgRSA3072, AlgRSA4096:
		modulusTLV := iso7816.FindTag(innerTLVs, 0x81)
		exponentTLV := iso7816.FindTag(innerTLVs, 0x82)
		if modulusTLV == nil || exponentTLV == nil {
			return nil, fmt.Errorf("RSA public key fields are incomplete")
		}

		exponent := new(big.Int).SetBytes(exponentTLV.Value)
		if !exponent.IsInt64() {
			return nil, fmt.Errorf("RSA exponent is too large")
		}

		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(modulusTLV.Value),
			E: int(exponent.Int64()),
		}, nil
	case AlgECCP256:
		return parseECDSAPublicKey(elliptic.P256(), innerTLVs)
	case AlgECCP384:
		return parseECDSAPublicKey(elliptic.P384(), innerTLVs)
	case AlgEd25519, AlgX25519:
		return parseOpaquePublicKey(algorithm, innerTLVs, 0x86)
	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		return parseOpaquePublicKey(algorithm, innerTLVs, 0x87)
	case AlgMLKEM512, AlgMLKEM768, AlgMLKEM1024:
		return parseOpaquePublicKey(algorithm, innerTLVs, 0x88)
	default:
		return nil, fmt.Errorf("unsupported key generation algorithm 0x%02X", algorithm)
	}
}

// parseOpaquePublicKey extracts a YubiKey 6 opaque public key for the given
// algorithm from the expected tag. Unknown tags or lengths produce a typed
// error, never a panic.
func parseOpaquePublicKey(algorithm byte, tlvs []*iso7816.TLV, tag uint) (crypto.PublicKey, error) {
	keyTLV := iso7816.FindTag(tlvs, tag)
	if keyTLV == nil {
		return nil, &UnsupportedPublicKeyError{Tag: tag, Length: -1, Detail: fmt.Sprintf("public key tag 0x%X not found for algorithm 0x%02X", tag, algorithm)}
	}
	size, ok := yubiKey6PublicKeyLength(algorithm)
	if !ok || len(keyTLV.Value) != size {
		return nil, &UnsupportedPublicKeyError{Tag: tag, Length: len(keyTLV.Value), Detail: fmt.Sprintf("unsupported key length %d for algorithm 0x%02X", len(keyTLV.Value), algorithm)}
	}
	return &OpaquePublicKey{Algorithm: algorithm, Raw: append([]byte(nil), keyTLV.Value...)}, nil
}

// StoreGeneratedPublicKey stores the generated public key in the slot's PIV
// data object using the same 0x53 wrapper shape used by SafeNet's PKCS#11
// interface after on-device key generation. YubiKey 6 RSA-3072/4096,
// Ed25519/X25519, ML-DSA, and ML-KEM keys are supported.
// Deprecated: this legacy convention is not a standard certificate encoding.
// Use a device adapter to select a qualified standalone storage location.
func (c *Client) StoreGeneratedPublicKey(slot Slot, algorithm byte, publicKey crypto.PublicKey) (err error) {
	c, tracker := c.startOperation(OperationStoreGeneratedPublicKey)
	defer func() { err = finishOperation(tracker, err) }()

	tag, err := ObjectIDForSlot(slot)
	if err != nil {
		return err
	}

	publicKeyTemplate, err := encodeGeneratedPublicKeyTemplate(algorithm, publicKey)
	if err != nil {
		return err
	}

	data := append([]byte{}, publicKeyTemplate...)
	data = append(data, iso7816.EncodeTLV(0x71, []byte{0x00})...)
	data = append(data, iso7816.EncodeTLV(0xFE, nil)...)

	tracker.SetStage("write")
	c = c.defaultOperationStep(operation.Step{Stage: "write", Role: operation.Target, Object: tag, Slot: byte(slot)})
	if err := c.PutData(tag, iso7816.EncodeTLV(0x53, data)); err != nil {
		return fmt.Errorf("piv: store generated public key for slot %s: %w", slot, err)
	}
	tracker.Confirm()
	return nil
}

func parseECDSAPublicKey(curve elliptic.Curve, tlvs []*iso7816.TLV) (crypto.PublicKey, error) {
	pointTLV := iso7816.FindTag(tlvs, 0x86)
	if pointTLV == nil {
		return nil, fmt.Errorf("EC public key point tag 0x86 not found")
	}

	x, y, err := internalutil.DecodeUncompressedPoint(curve, pointTLV.Value)
	if err != nil {
		return nil, fmt.Errorf("invalid EC public key point")
	}

	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

func encodeGeneratedPublicKeyTemplate(algorithm byte, publicKey crypto.PublicKey) ([]byte, error) {
	switch algorithm {
	case AlgRSA1024, AlgRSA2048, AlgRSA3072, AlgRSA4096:
		rsaKey, ok := publicKey.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("expected RSA public key, got %T", publicKey)
		}

		template := iso7816.EncodeTLV(0x81, rsaKey.N.Bytes())
		template = append(template, iso7816.EncodeTLV(0x82, big.NewInt(int64(rsaKey.E)).Bytes())...)
		return iso7816.EncodeTLV(0x7F49, template), nil
	case AlgECCP256, AlgECCP384:
		ecdsaKey, ok := publicKey.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("expected ECDSA public key, got %T", publicKey)
		}

		point, err := ecdsaKey.Bytes()
		if err != nil {
			return nil, err
		}
		return iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)), nil
	case AlgEd25519, AlgX25519:
		raw, err := opaquePublicKeyRaw(publicKey)
		if err != nil {
			return nil, err
		}
		if size, ok := yubiKey6PublicKeyLength(algorithm); !ok || len(raw) != size {
			return nil, fmt.Errorf("unsupported key length %d for algorithm 0x%02X", len(raw), algorithm)
		}
		return iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, raw)), nil
	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		raw, err := opaquePublicKeyRaw(publicKey)
		if err != nil {
			return nil, err
		}
		if size, ok := yubiKey6PublicKeyLength(algorithm); !ok || len(raw) != size {
			return nil, fmt.Errorf("unsupported key length %d for algorithm 0x%02X", len(raw), algorithm)
		}
		return iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x87, raw)), nil
	case AlgMLKEM512, AlgMLKEM768, AlgMLKEM1024:
		raw, err := opaquePublicKeyRaw(publicKey)
		if err != nil {
			return nil, err
		}
		if size, ok := yubiKey6PublicKeyLength(algorithm); !ok || len(raw) != size {
			return nil, fmt.Errorf("unsupported key length %d for algorithm 0x%02X", len(raw), algorithm)
		}
		return iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x88, raw)), nil
	default:
		return nil, fmt.Errorf("unsupported key algorithm 0x%02X", algorithm)
	}
}

func opaquePublicKeyRaw(publicKey crypto.PublicKey) ([]byte, error) {
	switch key := publicKey.(type) {
	case *OpaquePublicKey:
		if key == nil {
			return nil, fmt.Errorf("expected opaque public key, got nil")
		}
		return append([]byte(nil), key.Raw...), nil
	case OpaquePublicKey:
		return append([]byte(nil), key.Raw...), nil
	default:
		return nil, fmt.Errorf("expected opaque public key, got %T", publicKey)
	}
}
