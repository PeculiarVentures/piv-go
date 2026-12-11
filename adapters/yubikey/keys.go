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
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrKeyDeletionUnsupported reports that MOVE KEY is unavailable on this
// token. Callers can use errors.Is to detect it regardless of version text.
var ErrKeyDeletionUnsupported = errors.New("YubiKey PIV MOVE KEY is not supported")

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
// The outer transaction can reselect PIV. The firmware preflight can also
// switch to OTP or Management and return to PIV before key generation.
func (a *Adapter) GenerateKey(session *adapters.Session, slot piv.Slot, algorithm byte, pinPolicy byte, touchPolicy byte) (publicKey crypto.PublicKey, err error) {
	tracker := operation.New(piv.OperationGenerateKey)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()
	if err := requireSessionClient(session); err != nil {
		return nil, err
	}
	if err := piv.ValidateKeyGeneration(slot, algorithm, pinPolicy, touchPolicy); err != nil {
		return nil, err
	}
	if _, err := piv.ObjectIDForSlot(slot); err != nil {
		return nil, err
	}
	tracker.SetStage("begin")
	err = trackSession(session, tracker).WithTransaction(func(scoped *adapters.Session) error {
		tracker.SetStage("preflight")
		var err error
		publicKey, err = a.generateKey(scoped, slot, algorithm, pinPolicy, touchPolicy)
		if err == nil {
			tracker.Confirm()
		}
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
	publicKey, err := slotStep(session.Client, operation.Target, "generate command", slot, 0).GenerateKeyPairWithPolicies(slot, algorithm, pinPolicy, touchPolicy)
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
// The outer transaction can reselect PIV. The firmware preflight can also
// switch to OTP or Management and return to PIV before private-key import.
func (a *Adapter) ImportKey(session *adapters.Session, slot piv.Slot, algorithm byte, privateKey crypto.PrivateKey, pinPolicy byte, touchPolicy byte) (err error) {
	tracker := operation.New(piv.OperationImportKey)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()
	if err := requireSessionClient(session); err != nil {
		return err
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
	tracker.SetStage("begin")
	return trackSession(session, tracker).WithTransaction(func(scoped *adapters.Session) error {
		tracker.SetStage("preflight")
		if err := a.importKey(scoped, slot, algorithm, privateKey, publicKey, pinPolicy, touchPolicy); err != nil {
			return err
		}
		tracker.Confirm()
		return nil
	})
}

func (a *Adapter) importKey(session *adapters.Session, slot piv.Slot, algorithm byte, privateKey crypto.PrivateKey, publicKey crypto.PublicKey, pinPolicy, touchPolicy byte) error {
	if err := a.preflightKeyMutation(session, slot, algorithm, pinPolicy, touchPolicy, false); err != nil {
		return fmt.Errorf("import YubiKey key into slot %s: %w", slot, err)
	}
	session.Observe(adapters.LogLevelInfo, a, "import-key", "starting YubiKey key import for %s", slot)
	if piv.IsMLDSAAlgorithm(algorithm) {
		return a.importMLDSAKey(session, slot, algorithm, privateKey, publicKey, pinPolicy, touchPolicy)
	}
	storage, err := a.prepareKeyReplacement(session, slot, "import key")
	if err != nil {
		return err
	}
	session.Observe(adapters.LogLevelDebug, a, "import-key", "issuing IMPORT KEY for %s", slot)
	if err := slotStep(session.Client, operation.Target, "import command", slot, 0).ImportKey(slot, algorithm, privateKey, pinPolicy, touchPolicy); err != nil {
		return mutationError(slot, "import key", "import command", true, err)
	}
	session.Observe(adapters.LogLevelDebug, a, "import-key", "ensuring imported public key is available for %s", slot)
	if err := storage.store(session.Client, slot, algorithm, publicKey); err != nil {
		return mutationError(slot, "import key", "persist public key", true, err)
	}
	session.Observe(adapters.LogLevelInfo, a, "import-key", "completed YubiKey key import for %s", slot)
	return nil
}

// ML-DSA import requires native metadata. With that evidence available, the
// card can accept or reject the key before existing public objects are touched.
func (a *Adapter) importMLDSAKey(session *adapters.Session, slot piv.Slot, algorithm byte, privateKey crypto.PrivateKey, publicKey crypto.PublicKey, pinPolicy, touchPolicy byte) error {
	const action = "import ML-DSA key"
	tag, err := PublicKeyObjectID(slot)
	if err != nil {
		return fmt.Errorf("%s in slot %s: %w", action, slot, err)
	}
	owned, marked, _, err := inspectStandaloneStorage(session.Client, slot, tag)
	if err != nil {
		return fmt.Errorf("%s in slot %s: %w", action, slot, err)
	}
	if _, err := readSlotMetadata(session.Client, slot); err != nil && !isNotFound(err) {
		return fmt.Errorf("read slot %s metadata before ML-DSA import: %w", slot, err)
	}
	if err := session.AuthenticateManagementKey(a); err != nil {
		return fmt.Errorf("authenticate management key for slot %s: %w", slot, err)
	}
	session.Observe(adapters.LogLevelDebug, a, "import-key", "issuing ML-DSA IMPORT KEY for %s", slot)
	if err := slotStep(session.Client, operation.Target, "import command", slot, 0).ImportKey(slot, algorithm, privateKey, pinPolicy, touchPolicy); err != nil {
		if keyCommandMayHaveChanged(err) {
			return mutationError(slot, action, "import command", true, err)
		}
		return fmt.Errorf("%s in slot %s: %w", action, slot, err)
	}
	// Invalidate previous public evidence after a confirmed key change,
	// even if the new metadata is unavailable or does not match.
	session.Observe(adapters.LogLevelDebug, a, "import-key", "clearing previous public records for %s", slot)
	if owned || marked {
		clear := operationbridge.WithOperationStep(session.Client, operation.Step{
			Role: operation.Prepare, Stage: "clear previous public key",
			Slot: byte(slot), Object: tag, Required: true,
		})
		if err := clear.PutData(tag, iso7816.EncodeTLV(0x53, nil)); err != nil {
			return mutationError(slot, action, "clear previous public key", true, err)
		}
	}
	certTag, _ := piv.ObjectIDForSlot(slot) // The caller has already validated the slot.
	clearCert := operationbridge.WithOperationStep(session.Client, operation.Step{
		Role: operation.Prepare, Stage: "clear previous certificate",
		Slot: byte(slot), Object: certTag, Required: true,
	})
	if err := clearCert.DeleteCertificate(slot); err != nil {
		return mutationError(slot, action, "clear previous certificate", true, err)
	}
	session.Observe(adapters.LogLevelDebug, a, "import-key", "verifying imported ML-DSA public key for %s", slot)
	metadata, err := verifySlotMetadata(session.Client, slot, "verify imported public key")
	if err != nil {
		return mutationError(slot, action, "verify imported public key", true, err)
	}
	if metadata.Algorithm != algorithm || !piv.PublicKeysEqual(metadata.PublicKey, publicKey) {
		return mutationError(slot, action, "verify imported public key", true, piv.ErrPublicKeyConflict)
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
	case piv.AlgMLDSA44, piv.AlgMLDSA65, piv.AlgMLDSA87:
		public, err := piv.MLDSAPublicKeyFromSeed(effective, raw)
		if err != nil {
			return nil, err
		}
		return &piv.OpaquePublicKey{Algorithm: effective, Raw: public}, nil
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
	applyKeyDeletionWithLegacyFallback
	previewKeyReplacementDeletion
	applyPlannedKeyDeletion
)

type keyDeletion struct {
	move, clearStandard, clearStandalone bool
	privateState                         adapters.SlotState
	replacement                          *replacementDeletion
}

func (d keyDeletion) strategy() adapters.KeyDeletionStrategy {
	switch {
	case d.move && d.replacement != nil && !d.replacement.lacksMetadataPublicKey():
		return adapters.KeyDeletionNativeOrReplacement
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
	strategy := d.strategy()
	outcome := adapters.KeyDeletionAlreadyAbsent
	switch {
	case d.move:
		strategy, outcome = adapters.KeyDeletionNative, adapters.KeyDeletionPhysical
	case d.clearStandard || d.clearStandalone:
		outcome = adapters.KeyDeletionPublicCleaned
	}
	return adapters.KeyDeletionResult{Strategy: strategy, Outcome: outcome, PrivateKeyState: adapters.SlotStateAbsent}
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

// PlanKeyDeletion plans a native deletion attempt or public cleanup
// without authenticating or writing.
func (a *Adapter) PlanKeyDeletion(session *adapters.Session, slot piv.Slot) (adapters.KeyDeletionPlan, error) {
	plan, _, err := a.changeKeyDeletion(session, slot, previewKeyDeletion, nil)
	return plan, err
}

// PlanKeyDeletionWithOptions can authorize replacement if MOVE KEY is unsupported.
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
	_, result, err := a.changeKeyDeletion(session, slot, applyPlannedKeyDeletion, &plan)
	return result, err
}

func validateKeyDeletionPlan(slot piv.Slot, plan adapters.KeyDeletionPlan) error {
	if plan.Slot != slot {
		return fmt.Errorf("deletion plan is for slot %s, requested %s: %w", plan.Slot, slot, adapters.ErrKeyDeletionPlanChanged)
	}
	switch plan.Strategy {
	case adapters.KeyDeletionNative:
		// An opt-in plan may retain the assessment for rechecking even
		// when incomplete metadata limits it to native deletion.
	case adapters.KeyDeletionPublicCleanup, adapters.KeyDeletionNone:
		if plan.Replacement != nil {
			return adapters.ErrKeyDeletionPlanChanged
		}
	case adapters.KeyDeletionNativeOrReplacement, adapters.KeyDeletionReplacement:
		if plan.Replacement == nil {
			return adapters.ErrKeyDeletionPlanChanged
		}
	default:
		return adapters.ErrKeyDeletionPlanChanged
	}
	return nil
}

func (a *Adapter) changeKeyDeletion(session *adapters.Session, slot piv.Slot, mode keyDeletionMode, expected *adapters.KeyDeletionPlan) (plan adapters.KeyDeletionPlan, result adapters.KeyDeletionResult, err error) {
	var tracker *operation.Tracker
	if mode != previewKeyDeletion && mode != previewKeyReplacementDeletion {
		tracker = operation.New(piv.OperationDeleteKey)
		defer func() { err = operationbridge.FinishOperation(tracker, err) }()
		if expected != nil {
			if err := validateKeyDeletionPlan(slot, *expected); err != nil {
				return plan, result, err
			}
		}
	}
	tag, err := PublicKeyObjectID(slot)
	if err != nil {
		return plan, result, err
	}
	allowReplacement := mode == previewKeyReplacementDeletion || expected != nil && expected.Replacement != nil
	requireAbsent := expected != nil && (expected.Strategy == adapters.KeyDeletionNone || expected.Strategy == adapters.KeyDeletionPublicCleanup)
	if tracker != nil {
		tracker.SetStage("begin")
		session = trackSession(session, tracker)
	}
	err = session.WithTransaction(func(scoped *adapters.Session) error {
		if tracker != nil {
			tracker.SetStage("inspect slot")
		}
		deletion, err := a.inspectKeyDeletion(scoped, slot, allowReplacement, requireAbsent, mode == applyKeyDeletionWithLegacyFallback)
		if err != nil {
			return err
		}
		plan = adapters.KeyDeletionPlan{Slot: slot, Strategy: deletion.strategy(), PrivateKeyState: deletion.privateState}
		if deletion.replacement != nil {
			plan.Replacement = &deletion.replacement.plan
		}
		if expected != nil {
			switch {
			case expected.Replacement != nil:
				if plan.Replacement == nil || plan.PrivateKeyState != expected.PrivateKeyState ||
					plan.Strategy != expected.Strategy || *plan.Replacement != *expected.Replacement {
					return adapters.ErrKeyDeletionPlanChanged
				}
			case expected.Strategy == adapters.KeyDeletionNone && plan.Needed():
				return adapters.ErrKeyDeletionPlanChanged
			}
		}
		if tracker == nil {
			return nil
		}
		if !plan.Needed() {
			if deletion.replacement != nil {
				result = deletion.replacement.result(adapters.KeyDeletionAlreadyLogical)
			} else {
				result = deletion.result()
			}
			tracker.Confirm()
			return nil
		}
		tracker.SetStage("authenticate management key")
		result, err = a.deleteKey(scoped, slot, tag, deletion)
		if err == nil {
			tracker.Confirm()
		}
		return err
	})
	return plan, result, err
}

func (a *Adapter) inspectKeyDeletion(session *adapters.Session, slot piv.Slot, allowReplacement, requireAbsent, legacyDirect bool) (keyDeletion, error) {
	metadata, metaErr := readSlotMetadata(session.Client, slot)
	if metaErr != nil && !isNotFound(metaErr) && !isMetadataUnsupported(metaErr) {
		return keyDeletion{}, fmt.Errorf("delete YubiKey key from slot %s: read slot metadata: %w", slot, metaErr)
	}
	if requireAbsent && !isNotFound(metaErr) {
		return keyDeletion{}, adapters.ErrKeyDeletionPlanChanged
	}
	legacyProbe := isMetadataUnsupported(metaErr) && legacyDirect
	inspection, err := a.inspectSlot(session, slot, metadata, metaErr)
	if err != nil {
		return keyDeletion{}, err
	}
	for _, readErr := range []error{inspection.standardReadError, inspection.standaloneReadError} {
		if _, direct := piv.CommandResponseStatus(readErr); readErr != nil && !direct {
			return keyDeletion{}, readErr
		}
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
	deletion.move = true
	if allowReplacement {
		replacement, err := planReplacementDeletion(session, slot, metadata, metaErr, inspection, deletion)
		if err != nil {
			return keyDeletion{}, err
		}
		deletion.replacement = &replacement
		deletion.move = !replacement.resume
	}
	if legacyProbe {
		// Preserve the direct DeleteKey cleanup when the applet cannot
		// report its metadata or standard object through GET DATA.
		deletion.clearStandard = true
	}
	return deletion, nil
}

func (a *Adapter) deleteKey(session *adapters.Session, slot piv.Slot, tag uint, deletion keyDeletion) (adapters.KeyDeletionResult, error) {
	if err := session.AuthenticateManagementKey(a); err != nil {
		return adapters.KeyDeletionResult{}, fmt.Errorf("authenticate management key: %w", err)
	}
	if deletion.move {
		move := slotStep(session.Client, operation.Target, "delete command", slot, 0)
		unsupported, err := a.moveKeyForDeletion(session, move, slot)
		if unsupported && deletion.replacement != nil {
			if deletion.replacement.lacksMetadataPublicKey() {
				return adapters.KeyDeletionResult{}, fmt.Errorf("slot %s metadata omitted its public key required for replacement: %w", slot, err)
			}
			result, err := applyReplacementDeletion(session.Client, slot, tag, *deletion.replacement)
			if err == nil && result.Outcome == adapters.KeyDeletionLogical {
				operationbridge.ConfirmOperationFallback(move, func(evidence operation.CommandEvidence) bool {
					return evidence.Header == [4]byte{0x00, yubiKeyInsMoveKey, 0xFF, byte(slot)} &&
						isMoveKeyUnsupportedStatus(evidence.Status)
				})
			}
			return result, err
		}
		if err != nil {
			return adapters.KeyDeletionResult{}, err
		}
	} else if deletion.replacement != nil {
		return applyReplacementDeletion(session.Client, slot, tag, *deletion.replacement)
	}
	wrote := deletion.move
	if deletion.clearStandard {
		session.Observe(adapters.LogLevelDebug, a, "delete-key", "clearing slot object for %s", slot)
		if err := certificateObjectStep(session.Client, operation.Target, "clear slot object", slot).DeleteCertificate(slot); err != nil {
			return adapters.KeyDeletionResult{}, publicWriteError(slot, "delete key", "clear slot object", wrote, deletion.move, err)
		}
		wrote = true
	}
	if deletion.clearStandalone {
		if err := slotStep(session.Client, operation.Target, "clear standalone public key", slot, tag).
			PutData(tag, iso7816.EncodeTLV(0x53, nil)); err != nil {
			return adapters.KeyDeletionResult{}, publicWriteError(slot, "delete key", "clear standalone public key", wrote, deletion.move, err)
		}
	}
	session.Observe(adapters.LogLevelInfo, a, "delete-key", "completed YubiKey key deletion for %s", slot)
	return deletion.result(), nil
}

func (a *Adapter) moveKeyForDeletion(session *adapters.Session, client *piv.Client, slot piv.Slot) (unsupported bool, err error) {
	session.Observe(adapters.LogLevelDebug, a, "delete-key", "issuing YubiKey MOVE KEY delete command for %s", slot)
	cmd := &iso7816.Command{
		Cla: 0x00,
		Ins: yubiKeyInsMoveKey,
		P1:  0xFF,
		P2:  byte(slot),
		Le:  -1,
	}
	_, err = client.ExecuteChecked(cmd)
	if err == nil {
		return false, nil
	}
	status, _ := piv.CommandResponseStatus(err)
	if isMoveKeyUnsupportedStatus(status) {
		session.Observe(adapters.LogLevelInfo, a, "delete-key", "token rejected MOVE KEY as unsupported")
		return true, fmt.Errorf("delete YubiKey key from slot %s: %w: %w", slot, ErrKeyDeletionUnsupported, err)
	}
	if keyCommandMayHaveChanged(err) {
		return false, mutationError(slot, "delete key", "delete command", true, err)
	}
	return false, fmt.Errorf("delete YubiKey key from slot %s: %w", slot, err)
}

func isMoveKeyUnsupportedStatus(status uint16) bool {
	return status == iso7816.SwInsNotSupported || status == iso7816.SwClaNotSupported
}

func keyCommandMayHaveChanged(err error) bool {
	status, direct := piv.CommandResponseStatus(err)
	// An unhandled applet exception can occur after a command has changed the key.
	return !direct || status == iso7816.SwUnknown || internalutil.CardWriteMayHaveChanged(err)
}

var (
	_ adapters.KeyDeletionMutationAdapter = (*Adapter)(nil)
	_ adapters.KeyDeletionOptionsAdapter  = (*Adapter)(nil)
)
