package piv

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
	"math/big"

	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

// YubiKey PIN policy values for key generation and import.
const (
	// PinPolicyDefault omits the PIN policy tag, so the device applies its
	// own default policy instead of preserving the slot's previous policy.
	PinPolicyDefault byte = 0x00
	// PinPolicyNever disables PIN authentication for the slot key.
	PinPolicyNever byte = 0x01
	// PinPolicyOnce requires PIN verification once per session.
	PinPolicyOnce byte = 0x02
	// PinPolicyAlways requires PIN verification for each operation.
	PinPolicyAlways byte = 0x03
)

// YubiKey touch policy values for key generation and import.
const (
	// TouchPolicyDefault omits the touch policy tag, so the device applies
	// its own default policy instead of preserving the slot's previous policy.
	TouchPolicyDefault byte = 0x00
	// TouchPolicyNever disables touch confirmation for the slot key.
	TouchPolicyNever byte = 0x01
	// TouchPolicyAlways requires touch confirmation for each operation.
	TouchPolicyAlways byte = 0x02
	// TouchPolicyCached allows a cached touch confirmation.
	TouchPolicyCached byte = 0x03
)

// YubiKey IMPORT KEY (INS 0xFE) and policy extension tags.
const (
	// InsImportKey imports a private key into a PIV slot.
	InsImportKey byte = 0xFE
	// TagPinPolicy carries the slot PIN policy in generate/import payloads.
	TagPinPolicy uint = 0xAA
	// TagTouchPolicy carries the slot touch policy in generate/import payloads.
	TagTouchPolicy uint = 0xAB
)

// ImportKey imports a private key into the specified slot using the YubiKey
// IMPORT KEY command (00 FE <key_type> <slot>). Only two-prime RSA keys with
// exponent 65537 and ECDSA keys are supported for the baseline algorithms;
// YubiKey 6 RSA-3072/4096 use the same RSA halves encoding with half lengths
// 192/256, and Ed25519/X25519 import a 32-byte raw seed via tags 0x07/0x08.
// Ed25519 accepts ed25519.PrivateKey (seed taken from the first 32 bytes),
// X25519 accepts *ecdh.PrivateKey, and both accept *OpaquePrivateKey,
// OpaquePrivateKey, or a raw 32-byte []byte. ML-KEM imports the 64-byte raw
// seed (FIPS 203 d||z, identical for all variants) via tag 0x0A, accepting
// *OpaquePrivateKey, OpaquePrivateKey, or a raw []byte. ML-DSA uses the same
// input types with the 32-byte FIPS 204 seed via tag 0x09. The algorithm
// byte selects the key type and must match the private key. Policy
// value 0x00 (default) omits the corresponding tag, in which case the device
// applies its own default policy instead of preserving the slot's previous
// policy; values above 0x03 are rejected. It holds one connection reservation
// across all fragments of the import.
func (c *Client) ImportKey(slot Slot, algorithm byte, privateKey crypto.PrivateKey, pinPolicy byte, touchPolicy byte) (err error) {
	c, tracker := c.startOperation(OperationImportKey)
	defer func() { err = FinishOperation(tracker, err) }()

	data, err := encodeImportKeyData(algorithm, privateKey, pinPolicy, touchPolicy)
	if err != nil {
		return err
	}
	tracker.SetStage("write")
	c = c.defaultOperationStep(operation.Step{Stage: "write", Role: operation.Target, Slot: byte(slot)})
	if err := c.sendImportKey(slot, algorithm, data); err != nil {
		return err
	}
	tracker.Confirm()
	return nil
}

// ValidateKeyImport validates all import inputs without transmitting an APDU.
func ValidateKeyImport(algorithm byte, privateKey crypto.PrivateKey, pinPolicy, touchPolicy byte) error {
	if key, ok := privateKey.(*rsa.PrivateKey); ok {
		if key == nil || key.N == nil || key.D == nil || len(key.Primes) != 2 || key.Primes[0] == nil || key.Primes[1] == nil {
			return fmt.Errorf("piv: invalid RSA private key")
		}
		if err := key.Validate(); err != nil {
			return err
		}
	}
	if key, ok := privateKey.(ed25519.PrivateKey); ok && len(key) == ed25519.PrivateKeySize {
		if !bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) {
			return fmt.Errorf("piv: Ed25519 public/private key mismatch")
		}
	}
	_, err := encodeImportKeyData(algorithm, privateKey, pinPolicy, touchPolicy)
	return err
}

// sendImportKey issues IMPORT KEY (INS 0xFE), splitting payloads above the
// short-APDU limit into chained commands (CLA 0x10 intermediates, CLA 0x00
// final), mirroring ykman and PutData. Legacy firmware without extended-APDU
// support (for example YubiKey NEO) rejects a single extended-length IMPORT
// KEY with 6700, while RSA-2048 payloads always exceed 255 bytes.
func (c *Client) sendImportKey(slot Slot, algorithm byte, data []byte) error {
	release, err := c.acquireExchange()
	if err != nil {
		return fmt.Errorf("piv: import key into slot %s: %w", slot, &commandExecutionError{err: err})
	}
	defer release()

	if len(data) <= 0xFF {
		return c.importKeyChunk(0x00, slot, algorithm, data)
	}
	const maxChunkSize = 216
	offset := 0
	for len(data)-offset > maxChunkSize {
		if err := c.importKeyChunk(0x10, slot, algorithm, data[offset:offset+maxChunkSize]); err != nil {
			return c.commandChainError(err, offset != 0)
		}
		offset += maxChunkSize
	}
	return c.commandChainError(c.importKeyChunk(0x00, slot, algorithm, data[offset:]), true)
}

func (c *Client) importKeyChunk(cla byte, slot Slot, algorithm byte, chunk []byte) error {
	cmd := &iso7816.Command{
		Cla:  cla,
		Ins:  InsImportKey,
		P1:   algorithm,
		P2:   byte(slot),
		Data: chunk,
		Le:   -1,
	}
	if _, err := checkedCommandResponse(c.exchangeWithInitialStatus(cmd)); err != nil {
		return fmt.Errorf("piv: import key into slot %s: %w", slot, err)
	}
	return nil
}

func encodeImportKeyData(algorithm byte, privateKey crypto.PrivateKey, pinPolicy byte, touchPolicy byte) ([]byte, error) {
	switch k := privateKey.(type) {
	case *rsa.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("piv: nil RSA private key")
		}
	case *ecdsa.PrivateKey:
		if k == nil || k.Curve == nil || k.D == nil || k.X == nil || k.Y == nil || k.D.Sign() <= 0 || k.D.Cmp(k.Curve.Params().N) >= 0 {
			return nil, fmt.Errorf("piv: invalid ECDSA private key")
		}
		x, y := k.Curve.ScalarBaseMult(k.D.Bytes())
		if x.Cmp(k.X) != 0 || y.Cmp(k.Y) != 0 {
			return nil, fmt.Errorf("piv: ECDSA public/private key mismatch")
		}
	case *ecdh.PrivateKey:
		if k == nil {
			return nil, fmt.Errorf("piv: nil ECDH private key")
		}
	case *OpaquePrivateKey:
		if k == nil {
			return nil, fmt.Errorf("piv: nil opaque private key")
		}
	}

	if err := checkPolicyValue("PIN policy", pinPolicy); err != nil {
		return nil, err
	}
	if err := checkPolicyValue("touch policy", touchPolicy); err != nil {
		return nil, err
	}
	var data []byte
	switch key := privateKey.(type) {
	case *rsa.PrivateKey:
		if key.E != 65537 {
			return nil, fmt.Errorf("piv: unsupported RSA exponent %d, must be 65537", key.E)
		}
		if len(key.Primes) != 2 {
			return nil, fmt.Errorf("piv: unsupported RSA key with %d primes, exactly 2 primes are required", len(key.Primes))
		}
		if key.Precomputed.Dp == nil || key.Precomputed.Dq == nil || key.Precomputed.Qinv == nil {
			key.Precompute()
		}
		halfLen, err := rsaImportHalfLength(algorithm, key)
		if err != nil {
			return nil, err
		}
		data = append(data, iso7816.EncodeTLV(0x01, paddedBigInt(key.Primes[0], halfLen))...)
		data = append(data, iso7816.EncodeTLV(0x02, paddedBigInt(key.Primes[1], halfLen))...)
		data = append(data, iso7816.EncodeTLV(0x03, paddedBigInt(key.Precomputed.Dp, halfLen))...)
		data = append(data, iso7816.EncodeTLV(0x04, paddedBigInt(key.Precomputed.Dq, halfLen))...)
		data = append(data, iso7816.EncodeTLV(0x05, paddedBigInt(key.Precomputed.Qinv, halfLen))...)
	case *ecdsa.PrivateKey:
		scalarLen, err := ecdsaImportScalarLength(algorithm, key)
		if err != nil {
			return nil, err
		}
		data = iso7816.EncodeTLV(0x06, paddedBigInt(key.D, scalarLen))
	case ed25519.PrivateKey:
		if algorithm != AlgEd25519 {
			return nil, fmt.Errorf("piv: unsupported import algorithm 0x%02X for Ed25519 private key", algorithm)
		}
		if len(key) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("piv: unsupported Ed25519 private key length %d", len(key))
		}
		data = iso7816.EncodeTLV(0x07, append([]byte(nil), key.Seed()...))
	case *ecdh.PrivateKey:
		if algorithm != AlgX25519 {
			return nil, fmt.Errorf("piv: unsupported import algorithm 0x%02X for X25519 private key", algorithm)
		}
		if key.Curve() != ecdh.X25519() {
			return nil, fmt.Errorf("piv: unsupported ECDH curve for X25519 import")
		}
		raw := key.Bytes()
		if len(raw) != 32 {
			return nil, fmt.Errorf("piv: unsupported X25519 private key length %d", len(raw))
		}
		data = iso7816.EncodeTLV(0x08, raw)
	case *OpaquePrivateKey:
		raw, tag, err := opaqueImportFields(algorithm, key.Algorithm, key.Raw)
		if err != nil {
			return nil, err
		}
		data = iso7816.EncodeTLV(tag, raw)
	case OpaquePrivateKey:
		raw, tag, err := opaqueImportFields(algorithm, key.Algorithm, key.Raw)
		if err != nil {
			return nil, err
		}
		data = iso7816.EncodeTLV(tag, raw)
	case []byte:
		raw, tag, err := opaqueImportFields(algorithm, algorithm, key)
		if err != nil {
			return nil, err
		}
		data = iso7816.EncodeTLV(tag, raw)
	default:
		return nil, fmt.Errorf("piv: unsupported private key type %T", privateKey)
	}
	if pinPolicy != PinPolicyDefault {
		data = append(data, iso7816.EncodeTLV(TagPinPolicy, []byte{pinPolicy})...)
	}
	if touchPolicy != TouchPolicyDefault {
		data = append(data, iso7816.EncodeTLV(TagTouchPolicy, []byte{touchPolicy})...)
	}
	return data, nil
}

func rsaImportHalfLength(algorithm byte, key *rsa.PrivateKey) (int, error) {
	modulusLen, ok := rsaModulusLength(algorithm)
	if !ok {
		return 0, fmt.Errorf("piv: unsupported import algorithm 0x%02X", algorithm)
	}
	// Generated keys may carry a modulus up to 7 bits short of the nominal
	// size (leading zero bits); the halves encoding pads each factor to the
	// fixed half length either way.
	if key.Size() != modulusLen {
		wantBits := modulusLen * 8
		return 0, fmt.Errorf("piv: unsupported import: RSA-%d requires a %d-bit key, got %d bits: not supported", wantBits, wantBits, key.N.BitLen())
	}
	return modulusLen / 2, nil
}

func ecdsaImportScalarLength(algorithm byte, key *ecdsa.PrivateKey) (int, error) {
	switch algorithm {
	case AlgECCP256:
		if key.Curve.Params().BitSize != 256 {
			return 0, fmt.Errorf("piv: unsupported import: ECCP-256 requires a P-256 key")
		}
		return 32, nil
	case AlgECCP384:
		if key.Curve.Params().BitSize != 384 {
			return 0, fmt.Errorf("piv: unsupported import: ECCP-384 requires a P-384 key")
		}
		return 48, nil
	default:
		return 0, fmt.Errorf("piv: unsupported import algorithm 0x%02X", algorithm)
	}
}

func paddedBigInt(value *big.Int, length int) []byte {
	raw := value.Bytes()
	if len(raw) >= length {
		return raw
	}
	padded := make([]byte, length)
	copy(padded[length-len(raw):], raw)
	return padded
}

// opaqueImportFields validates raw private key material for Ed25519/X25519
// and ML-KEM import and resolves the IMPORT KEY tag: 0x07 for Ed25519,
// 0x08 for X25519, and 0x0A for ML-KEM. Ed25519/X25519 take a 32-byte raw
// seed. ML-DSA takes the 32-byte seed and ML-KEM takes the 64-byte seed
// (FIPS 203 d||z). The card expands both into the full private key. A zero
// key algorithm defers to the requested algorithm. Algorithm mismatch and
// wrong lengths are rejected before any APDU is sent.
func opaqueImportFields(requestedAlgorithm byte, keyAlgorithm byte, raw []byte) ([]byte, uint, error) {
	var tag uint
	wantLen := 32
	switch requestedAlgorithm {
	case AlgEd25519:
		tag = 0x07
	case AlgX25519:
		tag = 0x08
	case AlgMLDSA44, AlgMLDSA65, AlgMLDSA87:
		tag = 0x09
		wantLen = MLDSASeedLength
	case AlgMLKEM512, AlgMLKEM768, AlgMLKEM1024:
		tag = 0x0A
		wantLen = MLKEMSeedLength
	default:
		return nil, 0, fmt.Errorf("piv: unsupported import algorithm 0x%02X for raw private key", requestedAlgorithm)
	}
	if keyAlgorithm != 0 && keyAlgorithm != requestedAlgorithm {
		return nil, 0, fmt.Errorf("piv: unsupported import: key algorithm 0x%02X does not match requested algorithm 0x%02X", keyAlgorithm, requestedAlgorithm)
	}
	if len(raw) != wantLen {
		return nil, 0, fmt.Errorf("piv: unsupported raw private key length %d for algorithm 0x%02X, must be %d bytes", len(raw), requestedAlgorithm, wantLen)
	}
	return append([]byte(nil), raw...), tag, nil
}
