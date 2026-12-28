package safenet

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"

	"github.com/PeculiarVentures/piv-go/adapters"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrFusionRSA1024GenerationUnsupported indicates that managed RSA-1024
// generation is disabled by host policy on SafeNet Fusion readers.
var ErrFusionRSA1024GenerationUnsupported = errors.New("managed RSA-1024 generation is unsupported on SafeNet Fusion")

// GenerateKey replaces the slot's key and public objects, including its old
// certificate. It confirms generation metadata and the new mirror in the same
// transaction. An interruption during preparation may leave changes in place.
//
// After a lost generation response the card may already have created the key.
// An adapters.SlotMutationError at adapters.StageGenerateKey with
// PrivateKeyMayHaveChanged and no direct rejection denotes an uncertain write.
// On a new Fusion connection, FusionGeneratedSlotPublicObjectsAbsent can
// check the slot metadata and public storage. A matching metadata record
// can also describe a key generated earlier.
func (a *Adapter) GenerateKey(session *adapters.Session, slot piv.Slot, algorithm, pinPolicy, touchPolicy byte) (_ crypto.PublicKey, err error) {
	tracker := operation.New(piv.OperationGenerateKey)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()

	if pinPolicy != 0 || touchPolicy != 0 {
		return nil, fmt.Errorf("SafeNet does not support PIN/touch policies")
	}
	var key crypto.PublicKey
	tracker.SetStage("transaction")
	err = mutationSession(session, tracker).WithTransaction(func(session *adapters.Session) error {
		var err error
		key, err = a.generateKey(session, slot, algorithm)
		if err == nil {
			tracker.Confirm()
		}
		return err
	})
	return key, err
}

func (a *Adapter) generateKey(session *adapters.Session, slot piv.Slot, algorithm byte) (crypto.PublicKey, error) {
	if err := a.prepareGenerateKey(session, slot, algorithm); err != nil {
		return nil, err
	}
	generate, proof := operationbridge.WithCommandEvidence(session.Client, operation.Step{Stage: adapters.StageGenerateKey, Role: operation.Target, Slot: byte(slot)})
	key, err := generate.GenerateKeyPair(slot, algorithm)
	if err != nil {
		keyMayHaveChanged := internalutil.CardWriteMayHaveChanged(err)
		if isFusionReader(session.ReaderName) {
			if proof.SuccessfulResponse() {
				return nil, safeNetMutation(slot, "generate key", "decode generated public key", true, err)
			}
			_, directRejection := piv.CommandResponseStatus(err)
			keyMayHaveChanged = !errors.Is(err, iso7816.ErrNotTransmitted) && (!directRejection || keyMayHaveChanged)
		}
		return nil, safeNetMutation(slot, "generate key", adapters.StageGenerateKey, keyMayHaveChanged, err)
	}
	if err := a.finalizeGenerateKey(session, slot, algorithm, key); err != nil {
		return key, err
	}
	return key, nil
}

// PrepareGenerateKey runs the SafeNet-specific pre-generation sequence. Hold
// the same Session.WithTransaction scope through generation and finalization.
func (a *Adapter) PrepareGenerateKey(session *adapters.Session, slot piv.Slot, algorithm byte) error {
	return untrackedMutationError(piv.OperationPrepareGenerateKey, a.prepareGenerateKey(session, slot, algorithm))
}

// SupportsGenerationAlgorithm reports the adapter-wide generation algorithm
// support. Use ValidateGenerationAlgorithm for session-specific restrictions.
func (a *Adapter) SupportsGenerationAlgorithm(algorithm byte) bool {
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384:
		return true
	default:
		return false
	}
}

// ValidateGenerationAlgorithm checks adapter and session-specific generation
// support without card I/O or management credentials.
// Pass the reader name through [adapters.WithReaderName] to apply Fusion policy.
// Unnamed and unrecognized readers use the adapter-wide algorithm check.
func (a *Adapter) ValidateGenerationAlgorithm(session *adapters.Session, algorithm byte) error {
	if !a.SupportsGenerationAlgorithm(algorithm) {
		return fmt.Errorf("unsupported SafeNet generation algorithm %02X", algorithm)
	}
	// A Fusion rejected RSA-1024 after managed preparation cleared its
	// public objects. Apply a conservative policy to identified Fusion readers.
	if algorithm == piv.AlgRSA1024 && session != nil && isFusionReader(session.ReaderName) {
		return fmt.Errorf("%w. Use P-256 or P-384 for key generation", ErrFusionRSA1024GenerationUnsupported)
	}
	return nil
}

func (a *Adapter) prepareGenerateKey(session *adapters.Session, slot piv.Slot, algorithm byte) error {
	if err := requireSessionClient(session); err != nil {
		return err
	}
	generationTag, err := generationObjectTag(slot)
	if err != nil {
		return err
	}
	mirrorTag, err := mirrorObjectTag(slot)
	if err != nil {
		return err
	}
	if err := a.ValidateGenerationAlgorithm(session, algorithm); err != nil {
		return err
	}
	if err := authenticateForMutation(session, a); err != nil {
		return fmt.Errorf("authenticate management key: %w", err)
	}
	if err := selectAdminApplet(session.Client); err != nil {
		return err
	}
	if err := readVersion(session.Client); err != nil {
		return err
	}
	if err := readMetadata(session.Client, slot); err != nil {
		return err
	}
	var parameters []iso7816.TLV
	switch {
	case algorithm == piv.AlgECCP256:
		parameters = internalutil.SafeNetP256Parameters()
	case algorithm == piv.AlgECCP384 && isFusionReader(session.ReaderName):
		parameters = internalutil.SafeNetP384Parameters()
	}
	if err := loadECParameters(session.Client, slot, generationTag, algorithm, parameters); err != nil {
		return err
	}
	clearMirror := operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "clear previous mirror", Role: operation.Prepare, Object: mirrorTag, Slot: byte(slot)})
	if err := clearMirror.PutData(mirrorTag, iso7816.EncodeTLV(0x53, nil)); err != nil {
		return safeNetWriteError(slot, "generate key", "clear previous mirror", len(parameters) > 0, err)
	}
	standardTag, _ := piv.ObjectIDForSlot(slot) // generationObjectTag already validated the slot.
	clearCert := operationbridge.WithOperationStep(session.Client, operation.Step{
		Stage: "clear previous certificate", Role: operation.Prepare,
		Object: standardTag, Slot: byte(slot), Required: true,
	})
	if err := clearCert.DeleteCertificate(slot); err != nil {
		return safeNetMutation(slot, "generate key", "clear previous certificate", false, err)
	}
	return nil
}

// FinalizeGenerateKey stores and verifies the new mirror after generation. Use
// the transaction-scoped session that performed preparation and generation.
func (a *Adapter) FinalizeGenerateKey(session *adapters.Session, slot piv.Slot, algorithm byte, publicKey crypto.PublicKey) error {
	return untrackedMutationError(piv.OperationFinalizeGenerateKey, a.finalizeGenerateKey(session, slot, algorithm, publicKey))
}

func (a *Adapter) finalizeGenerateKey(session *adapters.Session, slot piv.Slot, algorithm byte, publicKey crypto.PublicKey) (finalErr error) {
	if err := requireSessionClient(session); err != nil {
		return err
	}
	defer func() {
		if finalErr != nil {
			finalErr = safeNetMutation(slot, "generate key", "finalize public storage", true, finalErr)
		}
	}()
	privateTag, err := mirrorObjectTag(slot)
	if err != nil {
		return fmt.Errorf("resolve SafeNet mirror object for slot %s: %w", slot, err)
	}

	obj, err := encodePublicObject(algorithm, publicKey)
	if err != nil {
		return fmt.Errorf("encode public object: %w", err)
	}

	store := operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "store generated public key", Role: operation.Target, Object: privateTag, Slot: byte(slot)})
	if err := store.PutData(privateTag, obj); err != nil {
		return fmt.Errorf("store SafeNet mirror object for slot %s: %w", slot, err)
	}

	genTag, err := generationObjectTag(slot)
	if err != nil {
		return err
	}

	verifyMetadata := operationbridge.WithOperationStep(session.Client, operation.Step{
		Stage: "verify generation metadata", Role: operation.Verify, Object: genTag, Slot: byte(slot), Required: true,
	})
	metadata, err := getMetadata(verifyMetadata, genTag)
	if err != nil {
		return fmt.Errorf("verify SafeNet generation metadata for slot %s: %w", slot, err)
	}
	if err := verifyGenerationMetadata(metadata, algorithm); err != nil {
		return fmt.Errorf("verify SafeNet generation metadata for slot %s: %w", slot, err)
	}

	verifyMirror := operationbridge.WithOperationStep(session.Client, operation.Step{
		Stage: "verify generated public key", Role: operation.Verify, Object: privateTag, Slot: byte(slot), Required: true,
	})
	stored, err := verifyMirror.GetData(privateTag)
	if err != nil {
		return fmt.Errorf("verify SafeNet mirror object for slot %s: %w", slot, err)
	}
	if !bytes.Equal(stored, obj) {
		return fmt.Errorf("verified SafeNet mirror object for slot %s does not match generated public key", slot)
	}

	return nil
}

func verifyGenerationMetadata(data []byte, algorithm byte) error {
	fields, err := generationMetadataFields(data)
	if err != nil {
		return err
	}

	for _, expected := range []struct {
		tag   uint
		name  string
		value byte
	}{
		{0x8A, "status", 0x05},
		{0x80, "algorithm", algorithm},
		{0x9D, "key state", 0x55},
	} {
		found := false
		for _, field := range fields {
			if field.Tag != expected.tag {
				continue
			}
			if found {
				return fmt.Errorf("generation metadata contains duplicate %s", expected.name)
			}
			if len(field.Value) != 1 {
				return fmt.Errorf("generation metadata %s has length %d, want 1", expected.name, len(field.Value))
			}
			if field.Value[0] != expected.value {
				return fmt.Errorf("generation metadata %s is %02X, expected %02X", expected.name, field.Value[0], expected.value)
			}
			found = true
		}
		if !found {
			return fmt.Errorf("generation metadata missing %s", expected.name)
		}
	}
	return nil
}

func generationMetadataFields(data []byte) ([]*iso7816.TLV, error) {
	root, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, err
	}
	// SafeNet returns flat fields or an E2 envelope. The verbose E2 form
	// can carry generation fields in its direct A1 metadata template.
	fields := root
	for _, field := range root {
		if field.Tag != 0xE2 {
			continue
		}
		inner, err := iso7816.ParseAllTLV(field.Value)
		if err != nil {
			return nil, err
		}
		fields = append(fields, inner...)
		for _, template := range inner {
			if template.Tag != 0xA1 {
				continue
			}
			metadata, err := iso7816.ParseAllTLV(template.Value)
			if err != nil {
				return nil, err
			}
			fields = append(fields, metadata...)
		}
	}
	return fields, nil
}

func loadECParameters(client *piv.Client, slot piv.Slot, tag uint, algorithm byte, parameters []iso7816.TLV) error {
	for index, parameter := range parameters {
		write := operationbridge.WithOperationStep(client, operation.Step{Stage: "load ECC parameters", Role: operation.Prepare, Object: tag, Slot: byte(slot)})
		if err := write.PutData(tag, encodeKeyComponent(0x7F49, algorithm, parameter.Tag, parameter.Value)); err != nil {
			return safeNetWriteError(slot, "generate key", "load ECC parameters", index > 0, err)
		}
	}
	return nil
}

func encodeKeyComponent(template uint, algorithm byte, tag uint, value []byte) []byte {
	inner := iso7816.EncodeTLV(0x80, []byte{algorithm})
	inner = append(inner, iso7816.EncodeTLV(tag, value)...)
	return iso7816.EncodeTLV(template, inner)
}

func (a *Adapter) resetSlot(client *piv.Client, slot piv.Slot) error {
	vendorTag, err := generationObjectTag(slot)
	if err != nil {
		return err
	}
	clearPrivate := operationbridge.WithOperationStep(client, operation.Step{Stage: "clear private key", Role: operation.Target, Object: vendorTag, Slot: byte(slot)})
	if err := clearPrivate.PutData(vendorTag, iso7816.EncodeTLV(0x7F48, nil)); err != nil {
		return fmt.Errorf("reset slot %s 7F48: %w", slot, err)
	}
	clearPublic := operationbridge.WithOperationStep(client, operation.Step{Stage: "clear generation public object", Role: operation.Target, Object: vendorTag, Slot: byte(slot)})
	if err := clearPublic.PutData(vendorTag, iso7816.EncodeTLV(0x7F49, nil)); err != nil {
		return fmt.Errorf("reset slot %s 7F49: %w", slot, err)
	}

	mirrorTag, err := mirrorObjectTag(slot)
	if err != nil {
		return err
	}
	clearMirror := operation.Step{Stage: "clear mirror public object", Object: mirrorTag, Slot: byte(slot)}
	if err := clearSafeNetObject(client, clearMirror, iso7816.EncodeTLV(0x53, nil), false); err != nil {
		return fmt.Errorf("reset slot %s mirror public object: %w", slot, err)
	}
	return nil
}

func encodePublicObject(algorithm byte, publicKey crypto.PublicKey) ([]byte, error) {
	actual, err := algorithmForPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	if actual != algorithm {
		return nil, fmt.Errorf("SafeNet public key algorithm mismatch")
	}
	return encodePublicMirror(algorithm, publicKey)
}

func encodePublicMirror(algorithm byte, publicKey crypto.PublicKey) ([]byte, error) {
	template, err := encodePublicKeyTemplate(algorithm, publicKey)
	if err != nil {
		return nil, err
	}
	data := append(template, iso7816.EncodeTLV(0x71, []byte{0x00})...)
	data = append(data, iso7816.EncodeTLV(0xFE, nil)...)
	return iso7816.EncodeTLV(0x53, data), nil
}

func encodePublicKeyTemplate(algorithm byte, publicKey crypto.PublicKey) ([]byte, error) {
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072:
		rsaKey, ok := publicKey.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("expected RSA public key, got %T", publicKey)
		}
		template := iso7816.EncodeTLV(0x81, rsaKey.N.Bytes())
		template = append(template, iso7816.EncodeTLV(0x82, big.NewInt(int64(rsaKey.E)).Bytes())...)
		return iso7816.EncodeTLV(0x7F49, template), nil
	case piv.AlgECCP256, piv.AlgECCP384:
		ecdsaKey, ok := publicKey.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("expected ECDSA public key, got %T", publicKey)
		}
		point, err := ecdsaKey.Bytes()
		if err != nil {
			return nil, err
		}
		return iso7816.EncodeTLV(0x7F49, iso7816.EncodeTLV(0x86, point)), nil
	default:
		return nil, fmt.Errorf("unsupported algorithm 0x%02X", algorithm)
	}
}

func algorithmForPublicKey(publicKey crypto.PublicKey) (byte, error) {
	algorithm, err := piv.PublicKeyAlgorithm(publicKey)
	if err != nil {
		return 0, err
	}
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384:
		return algorithm, nil
	}
	return 0, fmt.Errorf("unsupported SafeNet public key algorithm %02X", algorithm)
}
