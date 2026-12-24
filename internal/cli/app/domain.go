package app

import (
	"context"
	"crypto"
	"errors"

	"github.com/PeculiarVentures/piv-go/adapters"
	adaptersadmin "github.com/PeculiarVentures/piv-go/adapters/admin"
	adaptersinit "github.com/PeculiarVentures/piv-go/adapters/initialization"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func readCertificate(runtime *adapters.Runtime, slot piv.Slot) ([]byte, error) {
	if certificateAdapter, ok := runtime.Adapter.(adapters.CertificateAdapter); ok {
		return certificateAdapter.ReadCertificate(runtime.Session, slot)
	}
	tag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return nil, err
	}
	data, err := runtime.Session.Client.GetData(tag)
	if err != nil {
		return nil, err
	}
	description := describeStandardCertificateObject(data, nil, true)
	switch description.CertState {
	case adapters.SlotStateAbsent:
		return nil, iso7816.StatusError(iso7816.SwFileNotFound)
	case adapters.SlotStatePresent:
		return description.CertDER, nil
	default:
		return nil, errors.Join(piv.ErrMalformedPublicObject, description.CertError)
	}
}

func readPublicKey(runtime *adapters.Runtime, slot piv.Slot) (crypto.PublicKey, error) {
	if certificateAdapter, ok := runtime.Adapter.(adapters.CertificateAdapter); ok {
		return certificateAdapter.ReadPublicKey(runtime.Session, slot)
	}
	description, err := adapterslots.DescribeSlot(runtime, slot)
	if err != nil {
		return nil, err
	}
	return adapterslots.ResolvedPublicKey(description)
}

// describeStandardCertificateObject accepts opaque tag 70 bytes only after the
// container and compression passed validation. CertDER is assigned by the
// inspector before it tries to extract an X.509 public key from the payload.
func describeStandardCertificateObject(data []byte, readErr error, allowOpaque bool) adapters.SlotDescription {
	description := adapterslots.DescribeDataObject(data, readErr)
	if allowOpaque && description.CertState == adapters.SlotStateError && len(description.CertDER) > 0 {
		description.SetCertState(adapters.SlotStatePresent, nil)
		description.PublicKeyError = nil
		if description.KeyError != nil {
			description.PublicKeyError = errors.Join(piv.ErrMalformedPublicObject, description.KeyError)
		}
	}
	return description
}

func inspectCertificateMutation(runtime *adapters.Runtime, slot piv.Slot, allowOpaque bool) (adapters.SlotDescription, error) {
	if !allowOpaque || runtime.Adapter != nil {
		description, err := adapterslots.DescribeSlot(runtime, slot)
		if err != nil {
			return description, err
		}
		return description, description.ValidateCertificateMutation(slot)
	}
	tag, err := piv.ObjectIDForSlot(slot)
	if err != nil {
		return adapters.SlotDescription{}, err
	}
	data, readErr := runtime.Session.Client.GetData(tag)
	description := describeStandardCertificateObject(data, readErr, true)
	description.Slot = slot
	return description, description.ValidateCertificateMutation(slot)
}

func (target *ResolvedTarget) withTransaction(ctx context.Context, operation func(*adapters.Runtime) error) error {
	return target.Session.WithTransactionContext(ctx, func(session *adapters.Session) error {
		return operation(adapters.NewRuntime(session, target.Runtime.Adapter))
	})
}

// runSlotPrivateOperation keeps optional PIN verification and all RSA APDU
// fragments together on Fusion. Any PIN input must be resolved before entry.
func (target *ResolvedTarget) runSlotPrivateOperation(ctx context.Context, algorithm byte, pin string, operation func(*piv.Client) ([]byte, error)) ([]byte, *Warning, error) {
	run := func(client *piv.Client) ([]byte, error) {
		if pin != "" {
			if err := client.VerifyPIN(pin); err != nil {
				return nil, err
			}
		}
		return operation(client)
	}
	switch algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072, piv.AlgRSA4096:
		if fusionAdapter(target.Runtime) != nil {
			var result []byte
			var operationSucceeded bool
			err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
				var err error
				result, err = run(runtime.Session.Client)
				operationSucceeded = err == nil
				return err
			})
			var endErr *piv.TransactionEndError
			if operationSucceeded && errors.As(err, &endErr) && endErr.CallbackSucceeded {
				return result, &Warning{
					Code:    "transaction-cleanup-failed",
					Message: "The RSA operation completed. Ending the card transaction failed.",
				}, nil
			}
			return result, nil, err
		}
	}
	result, err := run(target.Session.Client)
	return result, nil, err
}

// withMutationTransaction records whether the changing callback confirmed its
// writes. A successful read, SELECT or idempotent callback confirms no write.
func (target *ResolvedTarget) withMutationTransaction(ctx context.Context, action string, slot piv.Slot, operation func(*adapters.Runtime) (bool, error)) (bool, error) {
	var changed bool
	err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		var err error
		changed, err = operation(runtime)
		return err
	})
	var endErr *piv.TransactionEndError
	if changed && errors.As(err, &endErr) && endErr.CallbackSucceeded {
		return true, &ConfirmedMutationError{Action: action, Slot: slot, Err: err}
	}
	return changed, err
}

func writeCertificate(runtime *adapters.Runtime, slot piv.Slot, certData []byte) error {
	if certificateAdapter, ok := runtime.Adapter.(adapters.CertificateAdapter); ok {
		return certificateAdapter.PutCertificate(runtime.Session, slot, certData)
	}
	return runtime.Session.Client.PutCertificate(slot, certData)
}

func clearCertificate(runtime *adapters.Runtime, slot piv.Slot) error {
	if certificateAdapter, ok := runtime.Adapter.(adapters.CertificateAdapter); ok {
		return certificateAdapter.DeleteCertificate(runtime.Session, slot)
	}
	return runtime.Session.Client.DeleteCertificate(slot)
}

func unsupportedManagedKeyOperation(action string) error {
	return UnsupportedError("managed key "+action+" is not supported on the selected token", "select an adapter that supports this operation for your token model with --adapter")
}

func checkKeyGenerationCapability(adapter adapters.Adapter, pinPolicy, touchPolicy byte) error {
	if _, ok := adapter.(adapters.KeyGenerationPolicyAdapter); ok {
		return nil
	}
	if _, ok := adapter.(adapters.KeyGenerationAdapter); !ok {
		return unsupportedManagedKeyOperation("generation")
	}
	if pinPolicy != piv.PinPolicyDefault || touchPolicy != piv.TouchPolicyDefault {
		return UnsupportedError("PIN/touch policies are not supported on the selected token", "use default policies or select a YubiKey token")
	}
	return nil
}

func generateKeyPairWithPolicies(runtime *adapters.Runtime, slot piv.Slot, algorithm byte, pinPolicy byte, touchPolicy byte) (crypto.PublicKey, error) {
	if err := checkKeyGenerationCapability(runtime.Adapter, pinPolicy, touchPolicy); err != nil {
		return nil, err
	}
	if !adapterAuthenticatesManagedKeys(runtime.Adapter) {
		if err := runtime.AuthenticateManagementKey(); err != nil {
			return nil, err
		}
	}
	if generator, ok := runtime.Adapter.(adapters.KeyGenerationPolicyAdapter); ok {
		return generator.GenerateKey(runtime.Session, slot, algorithm, pinPolicy, touchPolicy)
	}
	generator := runtime.Adapter.(adapters.KeyGenerationAdapter)
	if err := generator.PrepareGenerateKey(runtime.Session, slot, algorithm); err != nil {
		return nil, err
	}
	publicKey, err := runtime.Session.Client.GenerateKeyPair(slot, algorithm)
	if err != nil {
		return nil, err
	}
	if err := generator.FinalizeGenerateKey(runtime.Session, slot, algorithm, publicKey); err != nil {
		return nil, err
	}
	return publicKey, nil
}

func importKeyPair(runtime *adapters.Runtime, slot piv.Slot, algorithm byte, privateKey crypto.PrivateKey, pinPolicy byte, touchPolicy byte) error {
	importer, ok := runtime.Adapter.(adapters.KeyImportAdapter)
	if !ok {
		return unsupportedManagedKeyOperation("import")
	}
	if !adapterAuthenticatesManagedKeys(runtime.Adapter) {
		if err := runtime.AuthenticateManagementKey(); err != nil {
			return err
		}
	}
	return importer.ImportKey(runtime.Session, slot, algorithm, privateKey, pinPolicy, touchPolicy)
}

// Older extension hooks receive a pre-authenticated session. The built-in
// adapters authenticate after validating their own mutation preconditions.
func adapterAuthenticatesManagedKeys(adapter adapters.Adapter) bool {
	switch adapter.(type) {
	case *yubikey.Adapter, *safenet.Adapter:
		return true
	default:
		return false
	}
}

// kemDecapsulator is implemented by adapters that decapsulate ML-KEM
// ciphertexts with vendor-specific observability around the standard PIV
// decapsulation flow (for example the YubiKey adapter).
type kemDecapsulator interface {
	Decapsulate(session *adapters.Session, slot piv.Slot, algorithm byte, ciphertext []byte) ([]byte, error)
}

func decapsulateSecret(runtime *adapters.Runtime, algorithm byte, slot piv.Slot, ciphertext []byte) ([]byte, error) {
	if decapsulator, ok := runtime.Adapter.(kemDecapsulator); ok {
		return decapsulator.Decapsulate(runtime.Session, slot, algorithm, ciphertext)
	}
	return runtime.Session.Client.Decapsulate(algorithm, slot, ciphertext)
}

func attestKey(runtime *adapters.Runtime, slot piv.Slot) ([]byte, error) {
	if attester, ok := runtime.Adapter.(adapters.KeyAttestationAdapter); ok {
		return attester.AttestKey(runtime.Session, slot)
	}
	return nil, UnsupportedError("key attestation is not supported on the selected token", "inspect capabilities with piv info")
}

func describeSlot(runtime *adapters.Runtime, slot piv.Slot) (SlotView, error) {
	description, err := adapterslots.DescribeSlot(runtime, slot)
	if err != nil {
		return SlotView{}, err
	}
	publicError := ""
	if description.PublicKeyError != nil {
		publicError = description.PublicKeyError.Error()
	}
	return SlotView{
		Name:                  SlotName(slot),
		Hex:                   SlotHex(slot),
		KeyPresent:            description.KeyPresent,
		KeyUnknown:            description.KeyUnknown,
		KeyState:              description.KeyState,
		ManagedKeyState:       description.ManagedKeyState,
		ReplacementKeyPresent: description.ReplacementKeyPresent,
		PublicKeyError:        publicError,
		PublicKeyConsistent:   description.PublicKeyConsistent,
		KeyAlgorithm:          description.KeyAlgorithm,
		PublicKeySource:       description.PublicKeySource,
		PublicKeyRecovered:    description.PublicKeyRecovered,
		CertPresent:           description.CertPresent,
		CertLabel:             description.CertLabel,
	}, nil
}

func describeSelectedSlot(ctx context.Context, target *ResolvedTarget, slot piv.Slot, includeFusionContainer bool) (SlotView, error) {
	var result SlotView
	err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		var err error
		result, err = describeSlot(runtime, slot)
		if err != nil || !includeFusionContainer {
			return err
		}
		if adapter := fusionAdapter(runtime); adapter != nil {
			state, err := adapter.FusionSlotStatus(runtime.Session, slot)
			if err != nil {
				state = adapters.SlotStateUnknown
				result.FusionContainerError = fusionContainerError(err)
			}
			result.FusionContainerState = state
		}
		return nil
	})
	return result, err
}

func describePrimarySlots(ctx context.Context, target *ResolvedTarget) ([]SlotView, error) {
	result := make([]SlotView, 0, len(primarySlots))
	for _, slot := range primarySlots {
		description, err := describeSelectedSlot(ctx, target, slot, false)
		if err != nil {
			return nil, err
		}
		result = append(result, description)
	}
	return result, nil
}

func readPINStatus(runtime *adapters.Runtime, pinType piv.PINType) (adapters.PINStatus, error) {
	return adaptersadmin.ReadPINStatus(runtime, pinType)
}

func describeInitialization(runtime *adapters.Runtime) (adapters.InitializationRequirements, error) {
	return adaptersinit.DescribeInitializationWithRuntime(runtime)
}

func initializeToken(runtime *adapters.Runtime, params adapters.InitializeTokenParams) (*adapters.InitializationResult, error) {
	return adaptersinit.InitializeTokenWithRuntime(runtime, params)
}
