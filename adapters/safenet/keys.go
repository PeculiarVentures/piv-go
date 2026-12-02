package safenet

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"math/big"

	"github.com/PeculiarVentures/piv-go/adapters"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// GenerateKey provides the complete managed lifecycle and reports failures
// after preparation or a lost generation response as partial mutations.
func (a *Adapter) GenerateKey(session *adapters.Session, slot piv.Slot, algorithm, pinPolicy, touchPolicy byte) (crypto.PublicKey, error) {
	if pinPolicy != 0 || touchPolicy != 0 {
		return nil, fmt.Errorf("SafeNet does not support PIN/touch policies")
	}
	var key crypto.PublicKey
	err := session.WithTransaction(func(session *adapters.Session) error {
		var err error
		key, err = a.generateKey(session, slot, algorithm)
		return err
	})
	return key, err
}

func (a *Adapter) generateKey(session *adapters.Session, slot piv.Slot, algorithm byte) (crypto.PublicKey, error) {
	if err := a.PrepareGenerateKey(session, slot, algorithm); err != nil {
		return nil, err
	}
	key, err := session.Client.GenerateKeyPair(slot, algorithm)
	if err != nil {
		return nil, safeNetMutation(slot, "generate key", "generate command", internalutil.CardWriteMayHaveChanged(err), err)
	}
	if err := a.FinalizeGenerateKey(session, slot, algorithm, key); err != nil {
		return key, err
	}
	return key, nil
}

// PrepareGenerateKey runs the SafeNet-specific pre-generation sequence. Hold
// the same Session.WithTransaction scope through generation and finalization.
func (a *Adapter) PrepareGenerateKey(session *adapters.Session, slot piv.Slot, algorithm byte) error {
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
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgECCP256, piv.AlgECCP384:
	default:
		return fmt.Errorf("unsupported SafeNet generation algorithm %02X", algorithm)
	}
	if err := session.AuthenticateManagementKey(a); err != nil {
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
	parametersLoaded := algorithm == piv.AlgECCP256
	if parametersLoaded {
		if err := loadECCP256Parameters(session.Client, slot, generationTag, algorithm); err != nil {
			return err
		}
	}
	if err := session.Client.PutData(mirrorTag, iso7816.EncodeTLV(0x53, nil)); err != nil {
		return safeNetWriteError(slot, "generate key", "clear previous mirror", parametersLoaded, err)
	}
	if err := session.Client.DeleteCertificate(slot); err != nil {
		return safeNetMutation(slot, "generate key", "clear previous certificate", false, err)
	}
	return nil
}

// FinalizeGenerateKey stores and verifies the new mirror after generation. Use
// the transaction-scoped session that performed preparation and generation.
func (a *Adapter) FinalizeGenerateKey(session *adapters.Session, slot piv.Slot, algorithm byte, publicKey crypto.PublicKey) (finalErr error) {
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

	if err := session.Client.PutData(privateTag, obj); err != nil {
		return fmt.Errorf("store SafeNet mirror object for slot %s: %w", slot, err)
	}

	genTag, err := generationObjectTag(slot)
	if err != nil {
		return err
	}

	metadata, err := getMetadata(session.Client, genTag)
	if err != nil {
		return fmt.Errorf("verify SafeNet generation metadata for slot %s: %w", slot, err)
	}
	if err := verifyGenerationMetadata(metadata, algorithm); err != nil {
		return fmt.Errorf("verify SafeNet generation metadata for slot %s: %w", slot, err)
	}

	stored, err := session.Client.GetData(privateTag)
	if err != nil {
		return fmt.Errorf("verify SafeNet mirror object for slot %s: %w", slot, err)
	}
	if !bytes.Equal(stored, obj) {
		return fmt.Errorf("verified SafeNet mirror object for slot %s does not match generated public key", slot)
	}

	return nil
}

func verifyGenerationMetadata(data []byte, algorithm byte) error {
	tlvs, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return err
	}

	statusTLV := findRecursiveTLV(tlvs, 0x8A)
	if statusTLV == nil || len(statusTLV.Value) == 0 {
		return fmt.Errorf("generation metadata missing generation status")
	}
	if statusTLV.Value[0] != 0x05 {
		return fmt.Errorf("generation metadata status is %02X, expected 05", statusTLV.Value[0])
	}

	algorithmTLV := findRecursiveTLV(tlvs, 0x80)
	if algorithmTLV == nil || len(algorithmTLV.Value) == 0 {
		return fmt.Errorf("generation metadata missing algorithm")
	}
	if algorithmTLV.Value[0] != algorithm {
		return fmt.Errorf("generation metadata algorithm is %02X, expected %02X", algorithmTLV.Value[0], algorithm)
	}

	stateTLV := findRecursiveTLV(tlvs, 0x9D)
	if stateTLV == nil || len(stateTLV.Value) == 0 {
		return fmt.Errorf("generation metadata missing key state")
	}
	if stateTLV.Value[0] != 0x55 {
		return fmt.Errorf("generation metadata state is %02X, expected 55", stateTLV.Value[0])
	}

	return nil
}

// DeleteKey clears SafeNet vendor objects and the associated public data object for the slot.
func (a *Adapter) DeleteKey(session *adapters.Session, slot piv.Slot) error {
	return session.WithTransaction(func(session *adapters.Session) error {
		return a.deleteKey(session, slot)
	})
}

func (a *Adapter) deleteKey(session *adapters.Session, slot piv.Slot) error {
	vendorTag, err := generationObjectTag(slot)
	if err != nil {
		return err
	}
	mirrorTag, err := mirrorObjectTag(slot)
	if err != nil {
		return err
	}
	standardTag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return err
	}
	if err := session.AuthenticateManagementKey(a); err != nil {
		return fmt.Errorf("authenticate management key: %w", err)
	}
	const operation = "delete key"
	empty := iso7816.EncodeTLV(0x53, nil)
	if err := session.Client.PutData(standardTag, empty); err != nil {
		return safeNetWriteError(slot, operation, "clear standard slot object", false, err)
	}
	return clearManagedVendorSlot(session.Client, slot, vendorTag, mirrorTag, operation, true)
}

func clearManagedVendorSlot(client *piv.Client, slot piv.Slot, vendorTag, mirrorTag uint, operation string, priorMutation bool) error {
	if err := client.PutData(mirrorTag, iso7816.EncodeTLV(0x53, nil)); err != nil {
		return safeNetWriteError(slot, operation, "clear mirror public object", priorMutation, err)
	}
	if err := client.PutData(vendorTag, iso7816.EncodeTLV(0x7F48, nil)); err != nil {
		return safeNetMutation(slot, operation, "clear private key", internalutil.CardWriteMayHaveChanged(err), err)
	}
	if err := client.PutData(vendorTag, iso7816.EncodeTLV(0x7F49, nil)); err != nil {
		return safeNetMutation(slot, operation, "clear generation public object", true, err)
	}
	return nil
}

func loadECCP256Parameters(client *piv.Client, slot piv.Slot, tag uint, algorithm byte) error {
	for index, parameter := range eccP256Parameters {
		inner := iso7816.EncodeTLV(0x80, []byte{algorithm})
		inner = append(inner, iso7816.EncodeTLV(parameter.tag, parameter.value)...)
		if err := client.PutData(tag, iso7816.EncodeTLV(0x7F49, inner)); err != nil {
			return safeNetWriteError(slot, "generate key", "load ECC parameters", index > 0, err)
		}
	}
	return nil
}

func (a *Adapter) resetSlot(client *piv.Client, slot piv.Slot) error {
	vendorTag, err := generationObjectTag(slot)
	if err != nil {
		return err
	}
	if err := client.PutData(vendorTag, iso7816.EncodeTLV(0x7F48, nil)); err != nil {
		return fmt.Errorf("reset slot %s 7F48: %w", slot, err)
	}
	if err := client.PutData(vendorTag, iso7816.EncodeTLV(0x7F49, nil)); err != nil {
		return fmt.Errorf("reset slot %s 7F49: %w", slot, err)
	}

	mirrorTag, err := mirrorObjectTag(slot)
	if err != nil {
		return err
	}
	if err := client.PutData(mirrorTag, iso7816.EncodeTLV(0x53, nil)); err != nil {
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
	template, err := encodePublicKeyTemplate(algorithm, publicKey)
	if err != nil {
		return nil, err
	}
	data := append([]byte{}, template...)
	data = append(data, iso7816.EncodeTLV(0x71, []byte{0x00})...)
	data = append(data, iso7816.EncodeTLV(0xFE, nil)...)
	return iso7816.EncodeTLV(0x53, data), nil
}

func encodePublicKeyTemplate(algorithm byte, publicKey crypto.PublicKey) ([]byte, error) {
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048:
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
