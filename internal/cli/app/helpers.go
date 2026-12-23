package app

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var primarySlots = []piv.Slot{
	piv.SlotAuthentication,
	piv.SlotSignature,
	piv.SlotKeyManagement,
	piv.SlotCardAuth,
}

var slotNameMap = map[string]piv.Slot{
	"auth":      piv.SlotAuthentication,
	"9a":        piv.SlotAuthentication,
	"sign":      piv.SlotSignature,
	"9c":        piv.SlotSignature,
	"key-mgmt":  piv.SlotKeyManagement,
	"keymgmt":   piv.SlotKeyManagement,
	"key_mgmt":  piv.SlotKeyManagement,
	"9d":        piv.SlotKeyManagement,
	"card-auth": piv.SlotCardAuth,
	"cardauth":  piv.SlotCardAuth,
	"card_auth": piv.SlotCardAuth,
	"9e":        piv.SlotCardAuth,
	"mgmt":      piv.SlotManagement,
	"9b":        piv.SlotManagement,
}

var objectNameMap = func() map[string]uint {
	result := make(map[string]uint)
	for _, object := range piv.KnownObjects() {
		key := strings.ToLower(strings.ReplaceAll(object.Name, " ", "-"))
		key = strings.ReplaceAll(key, "(", "")
		key = strings.ReplaceAll(key, ")", "")
		result[key] = object.Tag
	}
	result["chuid"] = piv.ObjectCHUID
	result["ccc"] = piv.ObjectCCC
	return result
}()

// ParseSlot resolves a canonical or hexadecimal slot selector.
//
// The YubiKey attestation aliases "attestation" and "f9" resolve to the
// vendor attestation slot (0xF9) served from the attestation certificate
// object. Use a mutation-specific parser to reject the read-only attestation
// slot before any APDU.
func ParseSlot(value string) (piv.Slot, error) {
	return parseSlot(value, false)
}

func parseSlot(value string, allowRetired bool) (piv.Slot, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if slot, ok := slotNameMap[normalized]; ok {
		return slot, nil
	}
	if normalized == "attestation" || normalized == "f9" {
		return yubikey.SlotAttestation, nil
	}
	normalized = strings.TrimPrefix(normalized, "0x")
	parsed, err := strconv.ParseUint(normalized, 16, 8)
	if err == nil {
		slot := piv.Slot(parsed)
		switch slot {
		case piv.SlotAuthentication, piv.SlotManagement, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuth, yubikey.SlotAttestation:
			return slot, nil
		}
		if allowRetired && piv.IsRetiredSlot(slot) {
			return slot, nil
		}
	}
	hint := "use auth, sign, key-mgmt, card-auth, or a hexadecimal alias such as 9a"
	if allowRetired {
		hint = "use 9A, 9C, 9D, 9E, or a retired slot from 82 through 95"
	}
	return 0, UsageError(fmt.Sprintf("unsupported slot %q", value), hint)
}

// ParseSlotIncludingRetired also accepts retired slot selectors. The selected
// adapter determines whether the command can operate on a retired slot.
func ParseSlotIncludingRetired(value string) (piv.Slot, error) {
	return parseSlot(value, true)
}

// ParseSlotForKeyChange accepts primary and retired slots for key import,
// deletion, and single-slot reset. These commands check the adapter separately.
func ParseSlotForKeyChange(value string) (piv.Slot, error) {
	slot, err := ParseSlotIncludingRetired(value)
	if err != nil {
		return 0, err
	}
	if err := validateKeyChangeSlot(slot); err != nil {
		return 0, err
	}
	return slot, nil
}

func validateKeyChangeSlot(slot piv.Slot) error {
	if err := rejectAttestationSlot(slot); err != nil {
		return err
	}
	if _, err := piv.ObjectIDForSlot(slot); err != nil {
		return UsageError(fmt.Sprintf("slot %s is unavailable for this key operation", slot), "use 9A, 9C, 9D, or 9E, or a retired slot from 82 through 95 on SafeNet Fusion")
	}
	return nil
}

// ParseSlotForMutation resolves a slot selector for commands that modify the
// token. The YubiKey attestation slot (F9) is read-only and is rejected before
// any APDU reaches the token: overwriting it would destroy the factory
// attestation key.
func ParseSlotForMutation(value string) (piv.Slot, error) {
	return parseMutationSlot(value, false)
}

// ParseSlotForCertificateChange resolves selectors for certificate import and
// deletion. The mutation service checks whether the selected adapter supports
// retired slots.
func ParseSlotForCertificateChange(value string) (piv.Slot, error) {
	return parseMutationSlot(value, true)
}

func parseMutationSlot(value string, allowRetired bool) (piv.Slot, error) {
	slot, err := parseSlot(value, allowRetired)
	if err != nil {
		return 0, err
	}
	if err := rejectAttestationSlot(slot); err != nil {
		return 0, err
	}
	return slot, nil
}

// isAttestationSlot reports whether the slot is the read-only YubiKey
// attestation slot (0xF9).
func isAttestationSlot(slot piv.Slot) bool {
	return slot == yubikey.SlotAttestation
}

// rejectAttestationSlot rejects the read-only YubiKey attestation slot for
// token-modifying operations. Callers must invoke it before opening the
// target so a rejected slot never produces an APDU.
func rejectAttestationSlot(slot piv.Slot) error {
	if isAttestationSlot(slot) {
		return UsageError("attestation slot F9 is read-only", "use cert export to read the attestation certificate")
	}
	return nil
}

// SlotName returns the canonical human-readable slot name.
func SlotName(slot piv.Slot) string {
	switch slot {
	case piv.SlotAuthentication:
		return "auth"
	case piv.SlotManagement:
		return "mgmt"
	case piv.SlotSignature:
		return "sign"
	case piv.SlotKeyManagement:
		return "key-mgmt"
	case piv.SlotCardAuth:
		return "card-auth"
	default:
		return strings.ToLower(slot.String())
	}
}

// SlotHex returns the stable hexadecimal form of a slot selector.
func SlotHex(slot piv.Slot) string {
	return strings.ToLower(slot.String())
}

// ParseKeyAlgorithm resolves a key generation algorithm name. Names are
// case-insensitive and accept rsa1024, rsa2048, rsa3072, rsa4096, eccp256,
// eccp384 (with p256 and p384 aliases), ed25519, x25519, mldsa44, mldsa65,
// mldsa87 (YubiKey 6 preview), and mlkem512, mlkem768, mlkem1024. ML-KEM
// names select on-card decapsulation keys (generate/import/decapsulate);
// signing and on-card encapsulation stay unsupported.
func ParseKeyAlgorithm(value string) (byte, string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "p256", "eccp256":
		return piv.AlgECCP256, "p256", nil
	case "p384", "eccp384":
		return piv.AlgECCP384, "p384", nil
	case "rsa1024":
		return piv.AlgRSA1024, "rsa1024", nil
	case "rsa2048":
		return piv.AlgRSA2048, "rsa2048", nil
	case "rsa3072":
		return piv.AlgRSA3072, "rsa3072", nil
	case "rsa4096":
		return piv.AlgRSA4096, "rsa4096", nil
	case "ed25519":
		return piv.AlgEd25519, "ed25519", nil
	case "x25519":
		return piv.AlgX25519, "x25519", nil
	case "mldsa44":
		return piv.AlgMLDSA44, "mldsa44", nil
	case "mldsa65":
		return piv.AlgMLDSA65, "mldsa65", nil
	case "mldsa87":
		return piv.AlgMLDSA87, "mldsa87", nil
	case "mlkem512":
		return piv.AlgMLKEM512, "mlkem512", nil
	case "mlkem768":
		return piv.AlgMLKEM768, "mlkem768", nil
	case "mlkem1024":
		return piv.AlgMLKEM1024, "mlkem1024", nil
	default:
		return 0, "", UsageError(fmt.Sprintf("unsupported key algorithm %q", value), "use one of p256, p384, rsa1024, rsa2048, rsa3072, rsa4096, ed25519, x25519, mldsa44, mldsa65, mldsa87, mlkem512, mlkem768, or mlkem1024 (ml-dsa/ml-kem preview)")
	}
}

// ParsePINPolicy resolves a slot PIN policy name to its YubiKey policy byte.
// An empty value selects the default, which omits the policy tag so the
// device applies its own default instead of preserving the slot's policy.
func ParsePINPolicy(value string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "default":
		return piv.PinPolicyDefault, nil
	case "never":
		return piv.PinPolicyNever, nil
	case "once":
		return piv.PinPolicyOnce, nil
	case "always":
		return piv.PinPolicyAlways, nil
	default:
		return 0, UsageError(fmt.Sprintf("unsupported PIN policy %q", value), "use one of default, never, once, or always")
	}
}

// ParseTouchPolicy resolves a slot touch policy name to its YubiKey policy byte.
// An empty value selects the default, which omits the policy tag so the
// device applies its own default instead of preserving the slot's policy.
func ParseTouchPolicy(value string) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "default":
		return piv.TouchPolicyDefault, nil
	case "never":
		return piv.TouchPolicyNever, nil
	case "always":
		return piv.TouchPolicyAlways, nil
	case "cached":
		return piv.TouchPolicyCached, nil
	default:
		return 0, UsageError(fmt.Sprintf("unsupported touch policy %q", value), "use one of default, never, always, or cached")
	}
}

// ParsePrivateKeyData accepts PEM or DER private key input and returns the
// parsed private key. PKCS #8, SEC 1 EC, and PKCS #1 RSA encodings are
// supported.
func ParsePrivateKeyData(data []byte) (crypto.PrivateKey, error) {
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, IOError("unable to parse PEM private key", "provide a PEM or DER encoded private key", nil)
		}
		return parsePrivateKeyDER(block.Bytes)
	}
	return parsePrivateKeyDER(data)
}

func parsePrivateKeyDER(data []byte) (crypto.PrivateKey, error) {
	if key, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(data); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(data); err == nil {
		return key, nil
	}
	return nil, IOError("unable to parse private key input", "provide a PKCS #8, SEC 1, or PKCS #1 encoded private key", nil)
}

// ParsePrivateKeyForAlgorithm parses PEM, DER, or supported raw seeds for
// key import. Post-quantum keys are returned as algorithm-tagged seeds.
func ParsePrivateKeyForAlgorithm(data []byte, algorithm byte) (crypto.PrivateKey, error) {
	if piv.IsMLKEMAlgorithm(algorithm) || piv.IsMLDSAAlgorithm(algorithm) {
		key, err := parsePQPrivateKeyInput(data, algorithm)
		if err != nil {
			return nil, err
		}
		return key, nil
	}
	if algorithm != piv.AlgEd25519 && algorithm != piv.AlgX25519 {
		return ParsePrivateKeyData(data)
	}
	if key, err := ParsePrivateKeyData(data); err == nil {
		return key, nil
	}
	raw, err := parseRawSeed(data)
	if err != nil {
		return nil, IOError("unable to parse private key input", "provide a PKCS #8 private key or a raw 32-byte seed (binary, hex, or base64) for ed25519/x25519", err)
	}
	return &piv.OpaquePrivateKey{Algorithm: algorithm, Raw: raw}, nil
}

func parsePQPrivateKeyInput(data []byte, algorithm byte) (*piv.OpaquePrivateKey, error) {
	seedLength := piv.MLDSASeedLength
	if piv.IsMLKEMAlgorithm(algorithm) {
		seedLength = piv.MLKEMSeedLength
	}
	hint := fmt.Sprintf("provide a seed-bearing PKCS #8 key or a raw %d-byte seed for %s", seedLength, AlgorithmName(algorithm))
	trimmed := bytes.TrimSpace(data)
	der := data
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) && len(data) != seedLength {
		if bytes.Contains(trimmed, []byte("\n-----BEGIN ")) {
			return nil, IOError("expected one PKCS #8 PEM private key", hint, nil)
		}
		block, rest := pem.Decode(trimmed)
		if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, IOError("invalid PKCS #8 PEM private key", hint, nil)
		}
		der = block.Bytes
		defer clear(der)
	} else if seed, err := parseRawKeyBytes(data, seedLength); err == nil {
		return &piv.OpaquePrivateKey{Algorithm: algorithm, Raw: seed}, nil
	}
	key, err := piv.ParsePQPKCS8PrivateKey(der)
	if errors.Is(err, piv.ErrPrivateKeySeedRequired) {
		return nil, IOError("the private key contains only expanded material", hint, err)
	}
	if err != nil {
		return nil, IOError("unable to parse private key input", hint, err)
	}
	if key.Algorithm != algorithm {
		clear(key.Raw)
		return nil, UsageError(fmt.Sprintf("import key type mismatch: input contains %s", AlgorithmName(key.Algorithm)), hint)
	}
	return key, nil
}

func parseRawSeed(data []byte) ([]byte, error) {
	return parseRawKeyBytes(data, 32)
}

func parseRawKeyBytes(data []byte, want int) ([]byte, error) {
	// Binary input of the exact length is accepted verbatim first, so
	// seeds with whitespace-valued edge bytes (0x20/0x0A/0x0D/0x09)
	// round-trip without trimming. Trimming and hex/base64 decoding
	// apply only to textual formats afterwards.
	if len(data) == want {
		return append([]byte(nil), data...), nil
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == want {
		return append([]byte(nil), trimmed...), nil
	}
	text := strings.TrimSpace(string(trimmed))
	compact := strings.ReplaceAll(strings.ReplaceAll(text, " ", ""), "\n", "")
	compact = strings.ReplaceAll(compact, "\t", "")
	compact = strings.ReplaceAll(compact, "\r", "")
	if decoded, err := hex.DecodeString(compact); err == nil && len(decoded) == want {
		return decoded, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(compact); err == nil && len(decoded) == want {
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(compact); err == nil && len(decoded) == want {
		return decoded, nil
	}
	return nil, fmt.Errorf("expected %d raw key bytes, got %d input bytes", want, len(trimmed))
}

// ParseManagementAlgorithm resolves a management-key algorithm name.
func ParseManagementAlgorithm(value string) (byte, string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "auto", "":
		return 0, "auto", nil
	case "3des":
		return piv.Alg3DES, "3des", nil
	case "aes128":
		return piv.AlgAES128, "aes128", nil
	case "aes192":
		return piv.AlgAES192, "aes192", nil
	case "aes256":
		return piv.AlgAES256, "aes256", nil
	default:
		return 0, "", UsageError(fmt.Sprintf("unsupported management key algorithm %q", value), "use auto, 3des, aes128, aes192, or aes256")
	}
}

// AlgorithmName returns the stable name of a PIV algorithm identifier.
func AlgorithmName(value byte) string {
	switch value {
	case piv.AlgECCP256:
		return "p256"
	case piv.AlgECCP384:
		return "p384"
	case piv.AlgRSA1024:
		return "rsa1024"
	case piv.AlgRSA2048:
		return "rsa2048"
	case piv.AlgRSA3072:
		return "rsa3072"
	case piv.AlgRSA4096:
		return "rsa4096"
	case piv.AlgEd25519:
		return "ed25519"
	case piv.AlgX25519:
		return "x25519"
	case piv.AlgMLDSA44:
		return "mldsa44"
	case piv.AlgMLDSA65:
		return "mldsa65"
	case piv.AlgMLDSA87:
		return "mldsa87"
	case piv.AlgMLKEM512:
		return "mlkem512"
	case piv.AlgMLKEM768:
		return "mlkem768"
	case piv.AlgMLKEM1024:
		return "mlkem1024"
	case piv.Alg3DES:
		return "3des"
	case piv.AlgAES128:
		return "aes128"
	case piv.AlgAES192:
		return "aes192"
	case piv.AlgAES256:
		return "aes256"
	default:
		return fmt.Sprintf("0x%02x", value)
	}
}

// InferPublicKeyAlgorithm resolves a PIV algorithm identifier from a public key.
func InferPublicKeyAlgorithm(publicKey crypto.PublicKey) (byte, string, error) {
	switch key := publicKey.(type) {
	case *ecdh.PublicKey:
		if key != nil && key.Curve() == ecdh.X25519() {
			return piv.AlgX25519, "x25519", nil
		}
	case *ecdsa.PublicKey:
		switch key.Curve {
		case elliptic.P256():
			return piv.AlgECCP256, "p256", nil
		case elliptic.P384():
			return piv.AlgECCP384, "p384", nil
		default:
			return 0, "", UnsupportedError("the selected slot uses an unsupported elliptic curve", "use piv key public to inspect the slot")
		}
	case *rsa.PublicKey:
		bits := key.N.BitLen()
		if bits <= 1024 {
			return piv.AlgRSA1024, "rsa1024", nil
		}
		if bits <= 2048 {
			return piv.AlgRSA2048, "rsa2048", nil
		}
		if bits <= 3072 {
			return piv.AlgRSA3072, "rsa3072", nil
		}
		if bits <= 4096 {
			return piv.AlgRSA4096, "rsa4096", nil
		}
		return 0, "", UnsupportedError("the selected slot uses an unsupported RSA key size", "use a slot backed by rsa1024, rsa2048, rsa3072, or rsa4096")
	case *piv.OpaquePublicKey:
		return inferOpaqueKeyAlgorithm(key.Algorithm, publicKey)
	case piv.OpaquePublicKey:
		return inferOpaqueKeyAlgorithm(key.Algorithm, publicKey)
	}
	return 0, "", UnsupportedError(fmt.Sprintf("unsupported public key type %T", publicKey), "use piv key public to inspect the slot")
}

// inferOpaqueKeyAlgorithm resolves a PIV algorithm identifier from a
// YubiKey 6 opaque public key. Only recognized extension algorithms resolve;
// anything else stays an unsupported capability.
func inferOpaqueKeyAlgorithm(algorithm byte, publicKey crypto.PublicKey) (byte, string, error) {
	if piv.IsYubiKey6Algorithm(algorithm) {
		return algorithm, AlgorithmName(algorithm), nil
	}
	return 0, "", UnsupportedError(fmt.Sprintf("unsupported public key type %T", publicKey), "use piv key public to inspect the slot")
}

// opaquePublicKeyAlgorithm extracts the algorithm identifier from a YubiKey 6
// opaque public key in either pointer or value form.
func opaquePublicKeyAlgorithm(publicKey crypto.PublicKey) (byte, bool) {
	switch key := publicKey.(type) {
	case *piv.OpaquePublicKey:
		if key == nil {
			return 0, false
		}
		return key.Algorithm, true
	case piv.OpaquePublicKey:
		return key.Algorithm, true
	default:
		return 0, false
	}
}

// EncodeCertificate serializes a DER certificate as PEM or DER.
func EncodeCertificate(certDER []byte, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "pem":
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), nil
	case "der":
		return append([]byte(nil), certDER...), nil
	default:
		return nil, UsageError(fmt.Sprintf("unsupported certificate format %q", format), "use pem or der")
	}
}

// ParseCertificateData accepts PEM or DER certificate input and returns DER bytes.
func ParseCertificateData(data []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, IOError("unable to parse PEM certificate", "provide a PEM or DER encoded X.509 certificate", nil)
		}
		data = block.Bytes
	}
	if _, err := x509.ParseCertificate(data); err != nil {
		return nil, IOError("unable to parse certificate input", "provide a PEM or DER encoded X.509 certificate", err)
	}
	return append([]byte(nil), data...), nil
}

// ParseCertificateDataRaw unwraps a PEM certificate or copies DER input.
// Certificate import validates the subject key after decoding. The DER bytes
// are preserved verbatim, including whitespace-valued bytes in a signature.
func ParseCertificateDataRaw(data []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, IOError("unable to parse PEM certificate", "provide a PEM or DER encoded X.509 certificate", nil)
		}
		if len(block.Bytes) == 0 {
			return nil, IOError("unable to parse certificate input", "provide a PEM or DER encoded X.509 certificate", nil)
		}
		return append([]byte(nil), block.Bytes...), nil
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, IOError("unable to parse certificate input", "provide a PEM or DER encoded X.509 certificate", nil)
	}
	return append([]byte(nil), data...), nil
}

// EncodePublicKey serializes a public key as PKIX PEM or DER.
func EncodePublicKey(publicKey crypto.PublicKey, format string) ([]byte, error) {
	if algorithm, ok := opaquePublicKeyAlgorithm(publicKey); ok && algorithm == 0 {
		return nil, UnsupportedError("the selected slot key lacks algorithm context for PEM or DER export", "use piv key public --format raw, base64, or hex")
	}
	der, err := piv.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, InternalError("unable to encode public key", "inspect the slot and retry", err)
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "pem":
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
	case "der":
		return der, nil
	default:
		return nil, UsageError(fmt.Sprintf("unsupported public key format %q", format), "use pem or der")
	}
}

// EncodeBinary renders bytes using the requested encoding.
func EncodeBinary(data []byte, encoding string) ([]byte, string, error) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "base64":
		return []byte(base64.StdEncoding.EncodeToString(data) + "\n"), "base64", nil
	case "hex":
		return []byte(strings.ToUpper(hex.EncodeToString(data)) + "\n"), "hex", nil
	case "raw":
		return append([]byte(nil), data...), "raw", nil
	default:
		return nil, "", UsageError(fmt.Sprintf("unsupported output encoding %q", encoding), "use base64, hex, or raw")
	}
}

// ReadInputFile loads an input file or stdin when path is "-".
func ReadInputFile(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return nil, IOError("unable to read stdin", "provide valid input on stdin", err)
		}
		return data, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, IOError(fmt.Sprintf("unable to read %s", path), "check the file path and permissions", err)
	}
	return data, nil
}

// ParseObjectSelector resolves a known object name or hexadecimal tag.
func ParseObjectSelector(value string) (uint, string, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if tag, ok := objectNameMap[normalized]; ok {
		return tag, objectName(tag), nil
	}
	normalized = strings.TrimPrefix(normalized, "0x")
	parsed, err := strconv.ParseUint(normalized, 16, 32)
	if err != nil {
		return 0, "", UsageError(fmt.Sprintf("unsupported object selector %q", value), "use a known object name such as chuid or a hexadecimal tag such as 5fc102")
	}
	tag := uint(parsed)
	return tag, objectName(tag), nil
}

func objectName(tag uint) string {
	for _, object := range piv.KnownObjects() {
		if object.Tag == tag {
			return object.Name
		}
	}
	return ""
}

// BuildTLVNodes decodes a BER-TLV payload into a JSON-friendly tree.
func BuildTLVNodes(data []byte) ([]TLVNode, error) {
	tlvs, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, IOError("unable to decode TLV payload", "provide BER-TLV encoded input", err)
	}
	nodes := make([]TLVNode, 0, len(tlvs))
	for _, tlv := range tlvs {
		node, err := buildTLVNode(tlv)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, node)
	}
	return nodes, nil
}

func buildTLVNode(tlv *iso7816.TLV) (TLVNode, error) {
	if tlv == nil {
		return TLVNode{}, InternalError("unable to decode TLV payload", "provide BER-TLV encoded input", nil)
	}
	constructed := isConstructedTag(tlv.Tag)
	node := TLVNode{
		Tag:         strings.ToUpper(hex.EncodeToString(iso7816.EncodeTag(tlv.Tag))),
		Length:      len(tlv.Value),
		Constructed: constructed,
	}
	if !constructed || len(tlv.Value) == 0 {
		node.ValueHex = strings.ToUpper(hex.EncodeToString(tlv.Value))
		return node, nil
	}
	children, err := BuildTLVNodes(tlv.Value)
	if err != nil {
		node.ValueHex = strings.ToUpper(hex.EncodeToString(tlv.Value))
		return node, nil
	}
	node.Children = children
	return node, nil
}

func isConstructedTag(tag uint) bool {
	tagBytes := iso7816.EncodeTag(tag)
	return len(tagBytes) > 0 && tagBytes[0]&0x20 != 0
}

func sortedConfigValues(values []ConfigValueView) []ConfigValueView {
	result := append([]ConfigValueView(nil), values...)
	sort.Slice(result, func(left int, right int) bool {
		return result[left].Key < result[right].Key
	})
	return result
}
