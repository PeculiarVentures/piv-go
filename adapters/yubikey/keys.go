package yubikey

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrKeyDeletionUnsupported reports that MOVE KEY is unavailable on this
// token. Callers can use errors.Is to detect it regardless of version text.
var ErrKeyDeletionUnsupported = errors.New("key deletion is not supported on this firmware, requires 5.7.0 or later")

// ErrP384Unsupported reports a YubiKey NEO, which cannot generate or import
// P-384 keys.
var ErrP384Unsupported = errors.New("P-384 is not supported on YubiKey NEO")

// YubiKey key management instructions and policy extension tags.
const (
	// InsImportKey imports a private key into a PIV slot (INS 0xFE).
	InsImportKey = 0xFE
	// TagPinPolicy carries the slot PIN policy in generate/import payloads.
	TagPinPolicy = 0xAA
	// TagTouchPolicy carries the slot touch policy in generate/import payloads.
	TagTouchPolicy = 0xAB
)

// GenerateKey generates a key in the slot with the given algorithm and
// YubiKey PIN/touch policies. It verifies native public key metadata or
// stores the generated public key. Default policies (0x00) omit the AA/AB tags, in
// which case the device applies its own default policies instead of preserving
// the slot's previous policies.
func (a *Adapter) GenerateKey(session *adapters.Session, slot piv.Slot, algorithm byte, pinPolicy byte, touchPolicy byte) (crypto.PublicKey, error) {
	if err := requireSessionClient(session); err != nil {
		return nil, err
	}
	if err := piv.ValidateKeyGeneration(slot, algorithm, pinPolicy, touchPolicy); err != nil {
		return nil, err
	}
	if _, err := piv.ObjectIDForSlot(slot); err != nil {
		return nil, err
	}
	var publicKey crypto.PublicKey
	err := session.WithTransaction(func(scoped *adapters.Session) error {
		var err error
		publicKey, err = a.generateKey(scoped, slot, algorithm, pinPolicy, touchPolicy)
		return err
	})
	return publicKey, err
}

func (a *Adapter) generateKey(session *adapters.Session, slot piv.Slot, algorithm, pinPolicy, touchPolicy byte) (crypto.PublicKey, error) {
	if err := a.preflightKeyMutation(session, slot, algorithm, pinPolicy, touchPolicy, true); err != nil {
		return nil, fmt.Errorf("generate YubiKey key in slot %s: %w", slot, err)
	}
	session.Observe(adapters.LogLevelInfo, a, "generate-key", "starting YubiKey key generation for %s", slot)
	storage, err := a.prepareKeyReplacement(session, slot, "generate key")
	if err != nil {
		return nil, err
	}
	session.Observe(adapters.LogLevelDebug, a, "generate-key", "issuing GENERATE ASYMMETRIC KEY PAIR for %s", slot)
	publicKey, err := session.Client.GenerateKeyPairWithPolicies(slot, algorithm, pinPolicy, touchPolicy)
	if err != nil {
		return nil, mutationError(slot, "generate key", "generate command", true, err)
	}
	session.Observe(adapters.LogLevelDebug, a, "generate-key", "ensuring generated public key is available for %s", slot)
	if err := storage.store(session.Client, slot, algorithm, publicKey); err != nil {
		return publicKey, mutationError(slot, "generate key", "persist public key", true, err)
	}
	session.Observe(adapters.LogLevelInfo, a, "generate-key", "completed YubiKey key generation for %s", slot)
	return publicKey, nil
}

// ImportKey imports a private key into the slot with the given algorithm and
// YubiKey PIN/touch policies. It verifies native public key metadata or
// stores the imported public key. IMPORT KEY (INS 0xFE) only replaces the private
// key, so without this step firmwares without GET METADATA would keep serving
// a stale public key (or none) for the slot. Default policies (0x00) omit the
// AA/AB tags and the device applies its own defaults.
func (a *Adapter) ImportKey(session *adapters.Session, slot piv.Slot, algorithm byte, privateKey crypto.PrivateKey, pinPolicy byte, touchPolicy byte) error {
	if err := requireSessionClient(session); err != nil {
		return err
	}
	if piv.IsMLDSAAlgorithm(algorithm) {
		return fmt.Errorf("import YubiKey key into slot %s: unsupported algorithm 0x%02X: not supported by this release", slot, algorithm)
	}
	if _, err := piv.ObjectIDForSlot(slot); err != nil {
		return err
	}
	if err := piv.ValidateKeyImport(algorithm, privateKey, pinPolicy, touchPolicy); err != nil {
		return err
	}
	publicKey, err := importedPublicKey(algorithm, privateKey)
	if err != nil {
		return err
	}
	if _, err := piv.EncodePublicKeyObject(algorithm, publicKey); err != nil {
		return err
	}
	return session.WithTransaction(func(scoped *adapters.Session) error {
		return a.importKey(scoped, slot, algorithm, privateKey, publicKey, pinPolicy, touchPolicy)
	})
}

func (a *Adapter) importKey(session *adapters.Session, slot piv.Slot, algorithm byte, privateKey crypto.PrivateKey, publicKey crypto.PublicKey, pinPolicy, touchPolicy byte) error {
	if err := a.preflightKeyMutation(session, slot, algorithm, pinPolicy, touchPolicy, false); err != nil {
		return fmt.Errorf("import YubiKey key into slot %s: %w", slot, err)
	}
	session.Observe(adapters.LogLevelInfo, a, "import-key", "starting YubiKey key import for %s", slot)
	storage, err := a.prepareKeyReplacement(session, slot, "import key")
	if err != nil {
		return err
	}
	session.Observe(adapters.LogLevelDebug, a, "import-key", "issuing IMPORT KEY for %s", slot)
	if err := session.Client.ImportKey(slot, algorithm, privateKey, pinPolicy, touchPolicy); err != nil {
		return mutationError(slot, "import key", "import command", true, err)
	}
	session.Observe(adapters.LogLevelDebug, a, "import-key", "ensuring imported public key is available for %s", slot)
	if err := storage.store(session.Client, slot, algorithm, publicKey); err != nil {
		return mutationError(slot, "import key", "persist public key", true, err)
	}
	session.Observe(adapters.LogLevelInfo, a, "import-key", "completed YubiKey key import for %s", slot)
	return nil
}

// importedPublicKey derives the public half of an imported private key for
// storage in the adapter's public object. The requested algorithm
// supplies context for opaque and raw inputs: Ed25519/X25519 resolve a
// 32-byte seed, while ML-KEM-512/768/1024 expand the 64-byte seed into the
// encapsulation key (512 via circl, 768/1024 with the standard library).
func importedPublicKey(algorithm byte, privateKey crypto.PrivateKey) (crypto.PublicKey, error) {
	switch key := privateKey.(type) {
	case *rsa.PrivateKey:
		return &key.PublicKey, nil
	case *ecdsa.PrivateKey:
		return &key.PublicKey, nil
	case ed25519.PrivateKey:
		if len(key) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("unsupported Ed25519 private key length %d: not supported by this release", len(key))
		}
		public, ok := key.Public().(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("unsupported Ed25519 public key type %T: not supported by this release", key.Public())
		}
		return &piv.OpaquePublicKey{Algorithm: piv.AlgEd25519, Raw: append([]byte(nil), public...)}, nil
	case *ecdh.PrivateKey:
		if key.Curve() != ecdh.X25519() {
			return nil, fmt.Errorf("unsupported ECDH curve for X25519 import: not supported by this release")
		}
		public := key.PublicKey().Bytes()
		return &piv.OpaquePublicKey{Algorithm: piv.AlgX25519, Raw: append([]byte(nil), public...)}, nil
	case *piv.OpaquePrivateKey:
		if key == nil {
			return nil, fmt.Errorf("unsupported nil opaque private key: not supported by this release")
		}
		return opaqueImportPublicKey(algorithm, key.Algorithm, key.Raw)
	case piv.OpaquePrivateKey:
		return opaqueImportPublicKey(algorithm, key.Algorithm, key.Raw)
	case []byte:
		return opaqueImportPublicKey(algorithm, algorithm, key)
	default:
		return nil, fmt.Errorf("unsupported private key type %T: not supported by this release", privateKey)
	}
}

func opaqueImportPublicKey(requestedAlgorithm byte, keyAlgorithm byte, raw []byte) (crypto.PublicKey, error) {
	if piv.IsMLKEMAlgorithm(requestedAlgorithm) {
		if keyAlgorithm != 0 && keyAlgorithm != requestedAlgorithm {
			return nil, fmt.Errorf("unsupported import: key algorithm 0x%02X does not match requested algorithm 0x%02X: not supported by this release", keyAlgorithm, requestedAlgorithm)
		}
		ek, err := piv.MLKEMEncapsulationKeyFromSeed(requestedAlgorithm, raw)
		if err != nil {
			return nil, fmt.Errorf("%v: not supported by this release", err)
		}
		return &piv.OpaquePublicKey{Algorithm: requestedAlgorithm, Raw: ek}, nil
	}
	// Resolve the effective Ed25519/X25519 algorithm: a zero key algorithm
	// defers to the requested algorithm (mirroring opaqueImportFields).
	effective := requestedAlgorithm
	if effective == 0 {
		effective = keyAlgorithm
	} else if keyAlgorithm != 0 && keyAlgorithm != effective {
		return nil, fmt.Errorf("unsupported import: key algorithm 0x%02X does not match requested algorithm 0x%02X: not supported by this release", keyAlgorithm, requestedAlgorithm)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("unsupported raw private key length %d: not supported by this release", len(raw))
	}
	// Derive the real public half from the 32-byte seed so the publicly
	// readable slot object never stores the seed itself.
	switch effective {
	case piv.AlgEd25519:
		priv := ed25519.NewKeyFromSeed(raw)
		public, ok := priv.Public().(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("unsupported Ed25519 public key type %T: not supported by this release", priv.Public())
		}
		return &piv.OpaquePublicKey{Algorithm: piv.AlgEd25519, Raw: append([]byte(nil), public...)}, nil
	case piv.AlgX25519:
		priv, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("unsupported X25519 seed: %v: not supported by this release", err)
		}
		return &piv.OpaquePublicKey{Algorithm: piv.AlgX25519, Raw: append([]byte(nil), priv.PublicKey().Bytes()...)}, nil
	default:
		return nil, fmt.Errorf("unsupported raw private key algorithm 0x%02X: not supported by this release", effective)
	}
}

// CalculateSecret performs X25519 ECDH key agreement with the slot key.
func (a *Adapter) CalculateSecret(session *adapters.Session, slot piv.Slot, peerPublicKey []byte) ([]byte, error) {
	if err := requireSessionClient(session); err != nil {
		return nil, err
	}
	session.Observe(adapters.LogLevelDebug, a, "calculate-secret", "issuing GENERAL AUTHENTICATE ECDH for %s", slot)
	secret, err := session.Client.CalculateSecret(slot, peerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("calculate YubiKey ECDH secret for slot %s: %w", slot, err)
	}
	return secret, nil
}

// Decapsulate performs ML-KEM decapsulation with the slot key and a
// variant-sized ciphertext, passing the call through to the PIV client.
// Encapsulation stays host-side; the card only decapsulates.
func (a *Adapter) Decapsulate(session *adapters.Session, slot piv.Slot, algorithm byte, ciphertext []byte) ([]byte, error) {
	if err := requireSessionClient(session); err != nil {
		return nil, err
	}
	session.Observe(adapters.LogLevelDebug, a, "decapsulate", "issuing GENERAL AUTHENTICATE decapsulation for %s", slot)
	secret, err := session.Client.Decapsulate(algorithm, slot, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulate YubiKey KEM secret for slot %s: %w", slot, err)
	}
	return secret, nil
}

// ReadPublicKey resolves metadata, standalone/legacy templates and certificates.
// Errors from any contradictory or unreadable copy are not hidden by fallback.
func (a *Adapter) ReadPublicKey(session *adapters.Session, slot piv.Slot) (crypto.PublicKey, error) {
	if err := validateReadableSlot(slot); err != nil {
		return nil, err
	}
	return adapterslots.ReadWithTransaction(session, func(scoped *adapters.Session) (crypto.PublicKey, error) {
		metadata, metaErr := readSlotMetadata(scoped.Client, slot)
		if metaErr != nil && !isMetadataUnsupported(metaErr) && !isNotFound(metaErr) {
			return nil, fmt.Errorf("yubikey: read slot metadata: %w", metaErr)
		}
		inspection, err := a.inspectSlot(scoped, slot, metadata, metaErr)
		if err != nil {
			return nil, err
		}
		d := inspection.description
		key, resolveErr := adapterslots.ResolvedPublicKey(d)
		if errors.Is(resolveErr, piv.ErrPublicKeyNotFound) {
			if isNotFound(metaErr) {
				return nil, errors.Join(resolveErr, metaErr)
			}
			return nil, errors.Join(resolveErr, iso7816.StatusError(iso7816.SwFileNotFound))
		}
		if resolveErr == nil && d.PublicKeySource == adapters.PublicKeySourceCertificate {
			scoped.Observe(adapters.LogLevelDebug, a, "read-public-key", "using public key from slot certificate for %s", slot)
		}
		return key, resolveErr
	})
}

// DeleteKey removes a private key and its public objects from a YubiKey slot.
// When the key is already absent, it clears any remaining recognized public
// objects. With explicitly unsupported metadata, it retains the MOVE KEY probe.
func (a *Adapter) DeleteKey(session *adapters.Session, slot piv.Slot) error {
	_, _, err := a.changeKeyDeletion(session, slot, applyKeyDeletionWithLegacyFallback, nil)
	return err
}

type keyDeletionMode uint8

const (
	previewKeyDeletion keyDeletionMode = iota
	applyKeyDeletion
	applyEmptyKeyDeletion
	applyKeyPublicCleanup
	applyKeyDeletionWithLegacyFallback
	previewKeyReplacementDeletion
	applyKeyReplacementDeletion
)

type keyDeletion struct {
	move, clearStandard, clearStandalone bool
	privateState                         adapters.SlotState
	replacement                          *replacementDeletion
}

func (d keyDeletion) strategy() adapters.KeyDeletionStrategy {
	switch {
	case d.move:
		return adapters.KeyDeletionNative
	case d.replacement != nil:
		return adapters.KeyDeletionReplacement
	case d.clearStandard || d.clearStandalone:
		return adapters.KeyDeletionPublicCleanup
	default:
		return adapters.KeyDeletionNone
	}
}

func (d keyDeletion) result() adapters.KeyDeletionResult {
	outcome := adapters.KeyDeletionAlreadyAbsent
	switch {
	case d.move:
		outcome = adapters.KeyDeletionPhysical
	case d.clearStandard || d.clearStandalone:
		outcome = adapters.KeyDeletionPublicCleaned
	}
	return adapters.KeyDeletionResult{Strategy: d.strategy(), Outcome: outcome, PrivateKeyState: adapters.SlotStateAbsent}
}

// KeyDeletionNeeded inspects the current slot without authenticating or writing.
func (a *Adapter) KeyDeletionNeeded(session *adapters.Session, slot piv.Slot) (bool, error) {
	plan, err := a.PlanKeyDeletion(session, slot)
	return plan.Needed(), err
}

// ApplyKeyDeletion inspects the current physical slot and removes its key.
// If metadata confirms the key is absent, it clears any remaining public data.
func (a *Adapter) ApplyKeyDeletion(session *adapters.Session, slot piv.Slot) (bool, error) {
	result, err := a.DeleteKeyWithResult(session, slot)
	return result.Changed(), err
}

// PlanKeyDeletion reports the applicable native deletion or cleanup strategy
// without authenticating or writing.
func (a *Adapter) PlanKeyDeletion(session *adapters.Session, slot piv.Slot) (adapters.KeyDeletionPlan, error) {
	plan, _, err := a.changeKeyDeletion(session, slot, previewKeyDeletion, nil)
	return plan, err
}

// PlanKeyDeletionWithOptions permits an explicitly opted-in replacement on
// YubiKey firmware that does not support native key deletion.
func (a *Adapter) PlanKeyDeletionWithOptions(session *adapters.Session, slot piv.Slot, options adapters.KeyDeletionOptions) (adapters.KeyDeletionPlan, error) {
	if !options.AllowReplacement {
		return a.PlanKeyDeletion(session, slot)
	}
	plan, _, err := a.changeKeyDeletion(session, slot, previewKeyReplacementDeletion, nil)
	return plan, err
}

// DeleteKeyWithResult applies native deletion or resumes public cleanup.
func (a *Adapter) DeleteKeyWithResult(session *adapters.Session, slot piv.Slot) (adapters.KeyDeletionResult, error) {
	_, result, err := a.changeKeyDeletion(session, slot, applyKeyDeletion, nil)
	return result, err
}

// ApplyPlannedKeyDeletion revalidates slot state while honoring the planned
// strategy. A no-op plan verifies that nothing has appeared in the slot.
func (a *Adapter) ApplyPlannedKeyDeletion(session *adapters.Session, slot piv.Slot, plan adapters.KeyDeletionPlan) (adapters.KeyDeletionResult, error) {
	if plan.Slot != slot {
		return adapters.KeyDeletionResult{}, fmt.Errorf("deletion plan is for slot %s, requested %s: %w", plan.Slot, slot, adapters.ErrKeyDeletionPlanChanged)
	}
	switch plan.Strategy {
	case adapters.KeyDeletionNone:
		_, result, err := a.changeKeyDeletion(session, slot, applyEmptyKeyDeletion, nil)
		return result, err
	case adapters.KeyDeletionNative:
		return a.DeleteKeyWithResult(session, slot)
	case adapters.KeyDeletionReplacement:
		if plan.Replacement == nil {
			return adapters.KeyDeletionResult{}, adapters.ErrKeyDeletionPlanChanged
		}
		_, result, err := a.changeKeyDeletion(session, slot, applyKeyReplacementDeletion, &plan)
		return result, err
	case adapters.KeyDeletionPublicCleanup:
		_, result, err := a.changeKeyDeletion(session, slot, applyKeyPublicCleanup, nil)
		return result, err
	default:
		return adapters.KeyDeletionResult{}, adapters.ErrKeyDeletionPlanChanged
	}
}

func (a *Adapter) changeKeyDeletion(session *adapters.Session, slot piv.Slot, mode keyDeletionMode, expected *adapters.KeyDeletionPlan) (adapters.KeyDeletionPlan, adapters.KeyDeletionResult, error) {
	var plan adapters.KeyDeletionPlan
	var result adapters.KeyDeletionResult
	tag, err := PublicKeyObjectID(slot)
	if err != nil {
		return plan, result, err
	}
	err = session.WithTransaction(func(scoped *adapters.Session) error {
		deletion, err := a.inspectKeyDeletion(scoped, slot, mode)
		if err != nil {
			return err
		}
		plan = adapters.KeyDeletionPlan{Slot: slot, Strategy: deletion.strategy(), PrivateKeyState: deletion.privateState}
		if deletion.replacement != nil {
			plan.Replacement = &deletion.replacement.plan
		}
		if mode == previewKeyDeletion || mode == previewKeyReplacementDeletion {
			return nil
		}
		if mode == applyKeyReplacementDeletion {
			if deletion.replacement == nil || plan.PrivateKeyState != expected.PrivateKeyState ||
				*plan.Replacement != *expected.Replacement {
				return adapters.ErrKeyDeletionPlanChanged
			}
			result, err = a.applyReplacementDeletion(scoped, slot, tag, *deletion.replacement)
			return err
		}
		if plan.Needed() {
			if mode == applyEmptyKeyDeletion {
				return adapters.ErrKeyDeletionPlanChanged
			}
			if err := a.deleteKey(scoped, slot, tag, deletion); err != nil {
				return err
			}
		}
		result = deletion.result()
		return nil
	})
	return plan, result, err
}

func (a *Adapter) inspectKeyDeletion(session *adapters.Session, slot piv.Slot, mode keyDeletionMode) (keyDeletion, error) {
	metadata, metaErr := readSlotMetadata(session.Client, slot)
	if metaErr != nil && !isNotFound(metaErr) && !isMetadataUnsupported(metaErr) {
		return keyDeletion{}, fmt.Errorf("delete YubiKey key from slot %s: read slot metadata: %w", slot, metaErr)
	}
	if (mode == applyKeyPublicCleanup || mode == applyEmptyKeyDeletion) && !isNotFound(metaErr) {
		return keyDeletion{}, adapters.ErrKeyDeletionPlanChanged
	}
	legacyProbe := isMetadataUnsupported(metaErr) && mode == applyKeyDeletionWithLegacyFallback
	inspection, err := a.inspectSlot(session, slot, metadata, metaErr)
	if err != nil {
		return keyDeletion{}, err
	}
	d := inspection.description
	standard := inspection.standard
	// An invalid certificate payload or a conflict between two recognized
	// copies still identifies owned slot content during key deletion.
	parsedConflict := errors.Is(standard.PublicKeyError, piv.ErrPublicKeyConflict) &&
		standard.KeyError == nil && standard.CertError == nil
	if parsedConflict || standard.InvalidCertificatePayload || legacyProbe && isMetadataUnsupported(standard.PublicKeyError) {
		standard.PublicKeyError = nil
	}
	standaloneErr := d.StandaloneKeyError
	if isMetadataUnsupported(metaErr) && isStandaloneUnsupported(standaloneErr) {
		standaloneErr = nil
	}
	if err := errors.Join(standard.PublicKeyError, standaloneErr); err != nil {
		return keyDeletion{}, err
	}
	deletion := keyDeletion{
		privateState: d.KeyState, clearStandalone: d.StandaloneKeyState == adapters.SlotStatePresent || inspection.replacement.kind != 0,
		clearStandard: standard.PublicKey != nil || standard.CertState == adapters.SlotStatePresent || standard.InvalidCertificatePayload,
	}
	if isNotFound(metaErr) {
		// Public data can outlive native deletion. In that case only remove
		// the recognized remnants, without probing MOVE KEY.
		return deletion, nil
	}
	supported, version, err := a.preflightKeyDeletion(session, slot, mode == applyKeyDeletionWithLegacyFallback)
	if (mode == previewKeyReplacementDeletion || mode == applyKeyReplacementDeletion) && version != "" && errors.Is(err, ErrKeyDeletionUnsupported) {
		replacement, err := a.inspectReplacementDeletion(session, slot, version, metadata, metaErr, inspection, deletion.clearStandard)
		if err != nil {
			return keyDeletion{}, err
		}
		deletion.replacement = &replacement
		return deletion, nil
	}
	if err != nil {
		return keyDeletion{}, err
	}
	if legacyProbe {
		// Keep the historical direct DeleteKey probe when both the firmware
		// version and the slot are unobservable. Ambiguous read failures
		// have already stopped the operation.
		deletion.privateState = adapters.SlotStateUnknown
		deletion.clearStandard = true
	} else if d.KeyState != adapters.SlotStatePresent && !supported {
		return keyDeletion{}, fmt.Errorf("yubikey: slot %s: %w", slot, adapters.ErrKeyDeletionStateUnknown)
	}
	deletion.move = true
	return deletion, nil
}

func (a *Adapter) preflightKeyDeletion(session *adapters.Session, slot piv.Slot, preferOTP bool) (bool, string, error) {
	// A PIV-version response is sufficient to distinguish known-offered
	// native support from older applets. Keep the historical OTP-first
	// check for direct DeleteKey callers.
	if !preferOTP {
		version, err := readVersion(session.Client)
		if err == nil || !deletionVersionUnavailable(err) {
			supported, err := keyDeletionVersionSupport(slot, version, "PIV applet version", err)
			return supported, version, err
		}
	}
	version, err := a.OTPStatusVersion(session)
	if err == nil || errors.Is(err, ErrPIVRestore) || !deletionVersionUnavailable(err) {
		supported, err := keyDeletionVersionSupport(slot, version, "OTP status", err)
		return supported, "", err
	}
	if preferOTP {
		version, err := readVersion(session.Client)
		if err == nil || !deletionVersionUnavailable(err) {
			supported, err := keyDeletionVersionSupport(slot, version, "PIV applet version", err)
			return supported, version, err
		}
	}
	return false, "", nil
}

func deletionVersionUnavailable(err error) bool {
	return isMetadataUnsupported(err) || isNotFound(err)
}

func keyDeletionVersionSupport(slot piv.Slot, version, source string, err error) (bool, error) {
	if err != nil {
		return false, fmt.Errorf("delete YubiKey key from slot %s: read %s: %w", slot, source, err)
	}
	supported, err := supportsDeleteKeyVersion(version)
	if errors.Is(err, ErrCapabilityUnknown) {
		// On preview firmware, the MOVE KEY command remains authoritative
		// when slot metadata establishes that a private key is present.
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("delete YubiKey key from slot %s: %w", slot, err)
	}
	if !supported {
		return false, fmt.Errorf("delete YubiKey key from slot %s (%s %s): %w", slot, source, version, ErrKeyDeletionUnsupported)
	}
	return true, nil
}

func (a *Adapter) deleteKey(session *adapters.Session, slot piv.Slot, tag uint, deletion keyDeletion) error {
	if err := session.AuthenticateManagementKey(a); err != nil {
		return fmt.Errorf("authenticate management key: %w", err)
	}
	if deletion.move {
		if err := a.moveKeyForDeletion(session, slot); err != nil {
			return err
		}
	}
	wrote := deletion.move
	if deletion.clearStandard {
		session.Observe(adapters.LogLevelDebug, a, "delete-key", "clearing slot object for %s", slot)
		if err := session.Client.DeleteCertificate(slot); err != nil {
			return publicWriteError(slot, "delete key", "clear slot object", wrote, deletion.move, err)
		}
		wrote = true
	}
	if deletion.clearStandalone {
		if err := session.Client.PutData(tag, iso7816.EncodeTLV(0x53, nil)); err != nil {
			return publicWriteError(slot, "delete key", "clear standalone public key", wrote, deletion.move, err)
		}
	}
	session.Observe(adapters.LogLevelInfo, a, "delete-key", "completed YubiKey key deletion for %s", slot)
	return nil
}

func (a *Adapter) moveKeyForDeletion(session *adapters.Session, slot piv.Slot) error {
	session.Observe(adapters.LogLevelDebug, a, "delete-key", "issuing YubiKey MOVE KEY delete command for %s", slot)
	cmd := &iso7816.Command{
		Cla: 0x00,
		Ins: yubiKeyInsMoveKey,
		P1:  0xFF,
		P2:  byte(slot),
		Le:  -1,
	}
	resp, err := session.Client.Execute(cmd)
	if err != nil {
		return mutationError(slot, "delete key", "delete command", true, err)
	}
	if err := resp.Err(); err != nil {
		if iso7816.IsStatus(err, iso7816.SwInsNotSupported) {
			session.Observe(adapters.LogLevelInfo, a, "delete-key", "token rejected MOVE KEY")
			if version, versionErr := readVersion(session.Client); versionErr == nil {
				return fmt.Errorf("delete YubiKey key from slot %s (PIV applet version %s): %w", slot, version, ErrKeyDeletionUnsupported)
			}
			return fmt.Errorf("delete YubiKey key from slot %s: %w", slot, ErrKeyDeletionUnsupported)
		}
		if internalutil.CardWriteMayHaveChanged(err) {
			return mutationError(slot, "delete key", "delete command", true, err)
		}
		return fmt.Errorf("delete YubiKey key from slot %s: %w", slot, err)
	}
	return nil
}

var (
	_ adapters.KeyDeletionMutationAdapter = (*Adapter)(nil)
	_ adapters.KeyDeletionOptionsAdapter  = (*Adapter)(nil)
)
