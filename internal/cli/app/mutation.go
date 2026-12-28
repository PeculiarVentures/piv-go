package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/PeculiarVentures/piv-go/adapters"
	adaptersadmin "github.com/PeculiarVentures/piv-go/adapters/admin"
	"github.com/PeculiarVentures/piv-go/adapters/safenet"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/adapters/yubikey"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// CertImportRequest configures piv cert import.
type CertImportRequest struct {
	Global GlobalOptions
	Slot   piv.Slot
	Path   string
	// Raw is retained for compatibility. All imports validate the certificate
	// subject key against slot evidence.
	Raw bool
	// TrustInstalledCertificateKey enables the YubiKey certificate-only fallback.
	TrustInstalledCertificateKey bool
	// ManagementKey authenticates the certificate write on tokens whose
	// adapter requires it (YubiKey, SafeNet). Standard tokens skip it.
	ManagementKey SecretRequest
}

// DeleteRequest configures destructive delete flows.
type DeleteRequest struct {
	Global GlobalOptions
	Slot   piv.Slot
	Yes    bool
	DryRun bool
	// AllowReplacement opts key deletion in to adapter-managed replacement.
	AllowReplacement bool
	// ManagementKey authenticates certificate deletion on tokens whose
	// adapter requires it (YubiKey, SafeNet). Key deletion keeps its own
	// separate credential parameter and ignores this field.
	ManagementKey SecretRequest
}

// KeyGenerateRequest configures piv key generate.
type KeyGenerateRequest struct {
	Global        GlobalOptions
	Slot          piv.Slot
	Algorithm     byte
	AlgorithmName string
	PinPolicy     byte
	TouchPolicy   byte
	ManagementKey SecretRequest
	DryRun        bool
}

// KeyImportRequest configures piv key import.
type KeyImportRequest struct {
	Global        GlobalOptions
	Slot          piv.Slot
	Algorithm     byte
	AlgorithmName string
	Path          string
	PinPolicy     byte
	TouchPolicy   byte
	ManagementKey SecretRequest
	DryRun        bool
}

// SignRequest configures piv key sign.
type SignRequest struct {
	Global    GlobalOptions
	Slot      piv.Slot
	InputPath string
	Hash      string
	Encoding  string
	Out       string
	PIN       SecretRequest
	UsePIN    bool
}

// ChallengeRequest configures piv key challenge.
type ChallengeRequest struct {
	Global       GlobalOptions
	Slot         piv.Slot
	ChallengeHex string
	Encoding     string
	Out          string
	PIN          SecretRequest
	UsePIN       bool
}

// PINVerifyRequest configures piv pin verify.
type PINVerifyRequest struct {
	Global GlobalOptions
	PIN    SecretRequest
}

// PINChangeRequest configures piv pin change.
type PINChangeRequest struct {
	Global GlobalOptions
	OldPIN SecretRequest
	NewPIN SecretRequest
}

// PINUnblockRequest configures piv pin unblock.
type PINUnblockRequest struct {
	Global GlobalOptions
	PUK    SecretRequest
	NewPIN SecretRequest
}

// PUKChangeRequest configures piv puk change.
type PUKChangeRequest struct {
	Global GlobalOptions
	OldPUK SecretRequest
	NewPUK SecretRequest
}

// MGMVerifyRequest configures piv mgm verify.
type MGMVerifyRequest struct {
	Global        GlobalOptions
	Key           SecretRequest
	Algorithm     byte
	AlgorithmName string
}

// MGMRotateRequest configures piv mgm rotate.
type MGMRotateRequest struct {
	Global           GlobalOptions
	CurrentKey       SecretRequest
	NewKey           SecretRequest
	Algorithm        byte
	AlgorithmName    string
	NewAlgorithm     byte
	NewAlgorithmName string
	RequireTouch     bool
	Yes              bool
	DryRun           bool
}

// SetupInitRequest configures piv setup init.
type SetupInitRequest struct {
	Global        GlobalOptions
	ManagementKey SecretRequest
	Yes           bool
	DryRun        bool
}

// SetupResetRequest configures piv setup reset.
type SetupResetRequest struct {
	Global        GlobalOptions
	ManagementKey SecretRequest
	PUK           SecretRequest
	Yes           bool
	DryRun        bool
}

// SetupResetSlotRequest configures piv setup reset-slot.
type SetupResetSlotRequest struct {
	Global        GlobalOptions
	ManagementKey SecretRequest
	Slot          piv.Slot
	Yes           bool
	DryRun        bool
}

// MutationService orchestrates mutating token workflows.
type MutationService struct {
	targets *TargetResolver
	planner *OperationPlanner
	input   io.Reader
	stderr  io.Writer
}

// NewMutationService creates a mutation service.
func NewMutationService(targets *TargetResolver, planner *OperationPlanner, input io.Reader, stderr io.Writer) *MutationService {
	return &MutationService{targets: targets, planner: planner, input: input, stderr: stderr}
}

// CertImport installs a certificate whose subject key matches the slot key.
func (s *MutationService) CertImport(ctx context.Context, request CertImportRequest) (response Response, err error) {
	if err := rejectAttestationSlot(request.Slot); err != nil {
		return Response{}, err
	}
	inputData, err := ReadInputFile(request.Path, s.input)
	if err != nil {
		return Response{}, err
	}
	certData, err := ParseCertificateDataRaw(inputData)
	if err != nil {
		return Response{}, err
	}
	certKey, err := adapters.ParseCertificateImportKey(certData)
	if err != nil {
		return Response{}, err
	}
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = redactRetiredCertificateMutationError(err, request.Slot)
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	if err := requireFusionForRetiredSlot(target.Runtime, request.Slot); err != nil {
		return Response{}, err
	}
	if request.TrustInstalledCertificateKey {
		adapter, ok := target.Runtime.Adapter.(*yubikey.Adapter)
		if !ok {
			return Response{}, UsageError("--trust-installed-cert-key requires the YubiKey adapter", "select a YubiKey reader or omit the flag")
		}
		target.Runtime.Adapter = adapter.WithInstalledCertificateKeyFallback()
	}

	var needed bool
	if err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		var err error
		needed, err = certificateImportNeeded(runtime, request.Slot, certData, certKey)
		return err
	}); err != nil {
		return Response{}, err
	}
	changed := false
	if needed {
		if err := s.resolveCertificateCredentials(target.Runtime, request.Global, request.ManagementKey); err != nil {
			return Response{}, err
		}
		changed, err = target.withMutationTransaction(ctx, "certificate import", request.Slot, func(runtime *adapters.Runtime) (bool, error) {
			if adapter, ok := runtime.Adapter.(adapters.CertificateMutationAdapter); ok {
				return adapter.ApplyCertificateChange(runtime.Session, request.Slot, certData)
			}
			needed, err := certificateImportNeeded(runtime, request.Slot, certData, certKey)
			if err != nil || !needed {
				return false, err
			}
			if err := authenticateCertificateMutation(runtime); err != nil {
				return false, err
			}
			err = writeCertificate(runtime, request.Slot, certData)
			return err == nil, err
		})
		if err != nil && !changed {
			return Response{}, err
		}
	}
	note := "certificate already matches slot contents"
	if changed {
		note = fmt.Sprintf("installed certificate into slot %s", SlotName(request.Slot))
	}
	response = Response{
		Command: "cert-import",
		Target:  target.Summary,
		Result:  MutationResult{Action: "cert-import", Changed: changed, Notes: []string{note}},
	}
	response.traceLines = target.TraceLines()
	return response, err
}

func certificateImportNeeded(runtime *adapters.Runtime, slot piv.Slot, der []byte, key crypto.PublicKey) (bool, error) {
	if adapter, ok := runtime.Adapter.(adapters.CertificateMutationAdapter); ok {
		return adapter.CertificateChangeNeeded(runtime.Session, slot, der)
	}
	description, err := adapterslots.DescribeSlot(runtime, slot)
	if err != nil {
		return false, adapters.CertificateImportEvidenceError(err)
	}
	if err := description.ValidateCertificateMutation(slot); err != nil {
		return false, adapters.CertificateImportEvidenceError(err)
	}
	if description.PublicKeySource == adapters.PublicKeySourceStoredTemplate && description.StoredTemplateKey != nil {
		description.PublicKey = description.StoredTemplateKey
	}
	if err := description.ValidateCertificateKey(key); err != nil {
		return false, err
	}
	if description.CertState == adapters.SlotStatePresent && description.CertSource == adapters.CertificateSourceStandard && bytes.Equal(description.CertDER, der) {
		return false, nil
	}
	if _, ok := runtime.Adapter.(adapters.CertificateAdapter); !ok && description.PublicKeySource == adapters.PublicKeySourceStoredTemplate {
		return false, adapters.ErrCertificateKeyStorageUnavailable
	}
	return true, nil
}

// CertDelete deletes a certificate from a slot.
func (s *MutationService) CertDelete(ctx context.Context, request DeleteRequest) (response Response, err error) {
	if err := rejectAttestationSlot(request.Slot); err != nil {
		return Response{}, err
	}
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = redactRetiredCertificateMutationError(err, request.Slot)
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	if err := requireFusionForRetiredSlot(target.Runtime, request.Slot); err != nil {
		return Response{}, err
	}
	var needed bool
	if err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		var err error
		needed, err = certificateDeletionNeeded(runtime, request.Slot)
		return err
	}); err != nil {
		return Response{}, err
	}
	plan := s.planner.Build(
		fmt.Sprintf("delete certificate from slot %s", SlotName(request.Slot)),
		nil,
		[]string{fmt.Sprintf("remove the certificate stored in slot %s", SlotName(request.Slot))},
		nil,
	)
	if !needed {
		response := Response{Command: "cert-delete", Target: target.Summary, Result: MutationResult{Action: "cert-delete", Changed: false, Notes: []string{"certificate is already absent"}}}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	if request.DryRun {
		response := Response{Command: "cert-delete", Target: target.Summary, Result: MutationResult{Action: "cert-delete", DryRun: true, Plan: plan}}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	if err := s.planner.Confirm(plan, request.Global.NonInteractive, request.Yes); err != nil {
		return Response{}, err
	}
	if err := s.resolveCertificateCredentials(target.Runtime, request.Global, request.ManagementKey); err != nil {
		return Response{}, err
	}
	changed, err := target.withMutationTransaction(ctx, "certificate deletion", request.Slot, func(runtime *adapters.Runtime) (bool, error) {
		if adapter, ok := runtime.Adapter.(adapters.CertificateMutationAdapter); ok {
			return adapter.ApplyCertificateChange(runtime.Session, request.Slot, nil)
		}
		needed, err := certificateDeletionNeeded(runtime, request.Slot)
		if err != nil || !needed {
			return false, err
		}
		if err := authenticateCertificateMutation(runtime); err != nil {
			return false, err
		}
		err = clearCertificate(runtime, request.Slot)
		return err == nil, err
	})
	if err != nil && !changed {
		return Response{}, err
	}
	result := MutationResult{Action: "cert-delete", Changed: changed}
	if !changed {
		result.Notes = []string{"certificate is already absent"}
	}
	response = Response{Command: "cert-delete", Target: target.Summary, Result: result}
	response.traceLines = target.TraceLines()
	return response, err
}

func certificateDeletionNeeded(runtime *adapters.Runtime, slot piv.Slot) (bool, error) {
	if adapter, ok := runtime.Adapter.(adapters.CertificateMutationAdapter); ok {
		return adapter.CertificateChangeNeeded(runtime.Session, slot, nil)
	}
	if adapter, ok := runtime.Adapter.(adapters.CertificateAdapter); ok {
		_, err := adapter.ReadCertificate(runtime.Session, slot)
		if iso7816.IsStatus(err, iso7816.SwFileNotFound) || iso7816.IsStatus(err, iso7816.SwReferencedDataNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	description, err := inspectCertificateMutation(runtime, slot, true)
	if err != nil || description.CertState == adapters.SlotStateAbsent {
		return false, err
	}
	// Standard PUT DATA clears the whole certificate object. Only an
	// independently readable native key can survive that write.
	if description.CertSource == adapters.CertificateSourceStandard && description.KeyState == adapters.SlotStatePresent &&
		description.PublicKeySource == adapters.PublicKeySourceMetadata && !description.PublicKeyRecovered {
		if _, err := piv.PublicKeyAlgorithm(description.PublicKey); err == nil {
			return true, nil
		}
	}
	return false, UnsupportedError("certificate deletion cannot preserve the slot public key with the selected adapter",
		"select an adapter that supports the token's certificate lifecycle with --adapter")
}

// KeyGenerate generates a new slot key, including ML-KEM decapsulation keys
// on YubiKey 6 tokens (firmware 6.0+).
func (s *MutationService) KeyGenerate(ctx context.Context, request KeyGenerateRequest) (response Response, err error) {
	if err := rejectAttestationSlot(request.Slot); err != nil {
		return Response{}, err
	}
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	if err := checkKeyGenerationCapability(target.Runtime.Adapter, request.PinPolicy, request.TouchPolicy); err != nil {
		return Response{}, err
	}
	fusion := fusionAdapter(target.Runtime)
	fusionGeneration := fusion != nil && fusion.SupportsGenerationAlgorithm(request.Algorithm)
	if fusionGeneration {
		if err := fusion.ValidateGenerationAlgorithm(target.Runtime.Session, request.Algorithm); err != nil {
			return Response{}, err
		}
	}
	algorithmName, err := s.setManagementCredentials(target.Runtime, resolver, request.ManagementKey, 0)
	if err != nil {
		return Response{}, err
	}
	plan := s.planner.Build(
		fmt.Sprintf("generate a %s key in slot %s", request.AlgorithmName, SlotName(request.Slot)),
		[]string{fmt.Sprintf("management key (%s)", algorithmName)},
		[]string{fmt.Sprintf("replace the key material in slot %s", SlotName(request.Slot))},
		nil,
	)
	if request.DryRun {
		response := Response{Command: "key-generate", Target: target.Summary, Result: MutationResult{Action: "key-generate", DryRun: true, Plan: plan, Algorithm: request.AlgorithmName}}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	var fusionSerial []byte
	changed, err := target.withMutationTransaction(ctx, "key generation", request.Slot, func(runtime *adapters.Runtime) (bool, error) {
		if fusionGeneration &&
			request.PinPolicy == piv.PinPolicyDefault && request.TouchPolicy == piv.TouchPolicyDefault {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			serial, err := fusion.SerialNumberIfAvailable(runtime.Session)
			if err != nil {
				return false, fmt.Errorf("read SafeNet Fusion serial before key generation: %w", err)
			}
			fusionSerial = serial
			if err := ctx.Err(); err != nil {
				return false, err
			}
		}
		_, err := generateKeyPairWithPolicies(runtime, request.Slot, request.Algorithm, request.PinPolicy, request.TouchPolicy)
		return err == nil, err
	})
	if err != nil && !changed {
		if fusion != nil {
			err = s.checkIncompleteFusionGeneration(ctx, target, request, fusionSerial, err)
		}
		return Response{}, err
	}
	response = Response{Command: "key-generate", Target: target.Summary, Result: MutationResult{Action: "key-generate", Changed: changed, Algorithm: request.AlgorithmName}}
	response.traceLines = target.TraceLines()
	return response, err
}

// KeyImport imports a private key using the selected adapter. The input
// format and key type are validated before a slot is modified.
func (s *MutationService) KeyImport(ctx context.Context, request KeyImportRequest) (response Response, err error) {
	if err := validateKeyChangeSlot(request.Slot); err != nil {
		return Response{}, err
	}
	switch request.Algorithm {
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072, piv.AlgRSA4096,
		piv.AlgECCP256, piv.AlgECCP384,
		piv.AlgEd25519, piv.AlgX25519,
		piv.AlgMLDSA44, piv.AlgMLDSA65, piv.AlgMLDSA87,
		piv.AlgMLKEM512, piv.AlgMLKEM768, piv.AlgMLKEM1024:
	default:
		return Response{}, UsageError(fmt.Sprintf("unsupported import algorithm %q", request.AlgorithmName), "use p256, p384, rsa1024, rsa2048, rsa3072, rsa4096, ed25519, x25519, mldsa44, mldsa65, mldsa87, mlkem512, mlkem768, or mlkem1024")
	}
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	if _, ok := target.Runtime.Adapter.(adapters.KeyImportAdapter); !ok {
		return Response{}, unsupportedManagedKeyOperation("import")
	}
	fusion, isSafeNet := target.Runtime.Adapter.(*safenet.Adapter)
	if err := requireFusionForRetiredSlot(target.Runtime, request.Slot); err != nil {
		return Response{}, err
	}
	if isSafeNet {
		if err := fusion.ValidateImportTarget(target.Session, request.Slot, request.Algorithm, request.PinPolicy, request.TouchPolicy); err != nil {
			return Response{}, safeNetKeyImportTargetError(err)
		}
	}
	inputData, err := ReadInputFile(request.Path, s.input)
	if err != nil {
		return Response{}, err
	}
	privateKey, err := ParsePrivateKeyForAlgorithm(inputData, request.Algorithm)
	if err != nil {
		return Response{}, err
	}
	if err := checkImportKeyMatch(request.Algorithm, privateKey); err != nil {
		return Response{}, err
	}
	var plan *OperationPlan
	if isSafeNet {
		if err := fusion.ValidateImportKey(target.Session, request.Slot, request.Algorithm, privateKey, request.PinPolicy, request.TouchPolicy); err != nil {
			return Response{}, UsageError(err.Error(), "provide a consistent private key matching --alg")
		}
		if request.DryRun {
			plan = s.safeNetKeyImportPlan(request)
		} else if err := setSafeNetImportCredentials(target.Session, resolver, request.ManagementKey); err != nil {
			return Response{}, err
		}
	} else {
		algorithmName, err := s.setManagementCredentials(target.Runtime, resolver, request.ManagementKey, 0)
		if err != nil {
			return Response{}, err
		}
		plan = s.planner.Build(
			fmt.Sprintf("import a %s key into slot %s", request.AlgorithmName, SlotName(request.Slot)),
			[]string{fmt.Sprintf("management key (%s)", algorithmName)},
			[]string{fmt.Sprintf("replace the key material in slot %s", SlotName(request.Slot))},
			nil,
		)
	}
	if request.DryRun {
		response := Response{Command: "key-import", Target: target.Summary, Result: MutationResult{Action: "key-import", DryRun: true, Plan: plan, Algorithm: request.AlgorithmName}}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	changed, err := target.withMutationTransaction(ctx, "key import", request.Slot, func(runtime *adapters.Runtime) (bool, error) {
		err := importKeyPair(runtime, request.Slot, request.Algorithm, privateKey, request.PinPolicy, request.TouchPolicy)
		return err == nil, err
	})
	if isSafeNet && err != nil {
		err = safeNetKeyImportError(err, request.Slot)
	}
	if err != nil && !changed {
		return Response{}, err
	}
	response = Response{Command: "key-import", Target: target.Summary, Result: MutationResult{Action: "key-import", Changed: changed, Algorithm: request.AlgorithmName}}
	response.traceLines = target.TraceLines()
	return response, err
}

func checkImportKeyMatch(algorithm byte, privateKey crypto.PrivateKey) error {
	switch algorithm {
	case piv.AlgECCP256:
		key, ok := privateKey.(*ecdsa.PrivateKey)
		if !ok {
			return UsageError(fmt.Sprintf("import key type mismatch: p256 requires an EC private key, got %T", privateKey), "provide a P-256 private key for --alg p256")
		}
		if key.Curve.Params().BitSize != 256 {
			return UsageError("import key type mismatch: p256 requires a P-256 private key", "provide a P-256 private key for --alg p256")
		}
		return nil
	case piv.AlgECCP384:
		key, ok := privateKey.(*ecdsa.PrivateKey)
		if !ok {
			return UsageError(fmt.Sprintf("import key type mismatch: p384 requires an EC private key, got %T", privateKey), "provide a P-384 private key for --alg p384")
		}
		if key.Curve.Params().BitSize != 384 {
			return UsageError("import key type mismatch: p384 requires a P-384 private key", "provide a P-384 private key for --alg p384")
		}
		return nil
	case piv.AlgRSA1024, piv.AlgRSA2048, piv.AlgRSA3072, piv.AlgRSA4096:
		key, ok := privateKey.(*rsa.PrivateKey)
		if !ok {
			return UsageError(fmt.Sprintf("import key type mismatch: %s requires an RSA private key, got %T", AlgorithmName(algorithm), privateKey), fmt.Sprintf("provide an RSA private key for --alg %s", AlgorithmName(algorithm)))
		}
		wantBits := map[byte]int{piv.AlgRSA1024: 1024, piv.AlgRSA2048: 2048, piv.AlgRSA3072: 3072, piv.AlgRSA4096: 4096}[algorithm]
		// Generated keys may carry a modulus up to 7 bits short of the
		// nominal size (leading zero bits); such keys remain valid for
		// import. Genuinely wrong sizes reject as unsupported (exit 4),
		// never as usage errors.
		if bits := key.N.BitLen(); bits > wantBits || bits <= wantBits-8 {
			return UnsupportedError(fmt.Sprintf("import key size mismatch: %s requires a %d-bit key, got %d bits: not supported by this release", AlgorithmName(algorithm), wantBits, key.N.BitLen()), fmt.Sprintf("provide an RSA-%d private key for --alg %s", wantBits, AlgorithmName(algorithm)))
		}
		return nil
	case piv.AlgEd25519:
		switch key := privateKey.(type) {
		case ed25519.PrivateKey:
			if len(key) != ed25519.PrivateKeySize {
				return UsageError(fmt.Sprintf("import key type mismatch: ed25519 requires a %d-byte private key, got %d bytes", ed25519.PrivateKeySize, len(key)), "provide an Ed25519 private key for --alg ed25519")
			}
			return nil
		case *piv.OpaquePrivateKey:
			if key == nil || len(key.Raw) != 32 {
				return UsageError("import key type mismatch: ed25519 requires a 32-byte raw seed", "provide a raw 32-byte seed (binary, hex, or base64) for --alg ed25519")
			}
			return nil
		case piv.OpaquePrivateKey:
			if len(key.Raw) != 32 {
				return UsageError("import key type mismatch: ed25519 requires a 32-byte raw seed", "provide a raw 32-byte seed (binary, hex, or base64) for --alg ed25519")
			}
			return nil
		case []byte:
			if len(key) != 32 {
				return UsageError("import key type mismatch: ed25519 requires a 32-byte raw seed", "provide a raw 32-byte seed (binary, hex, or base64) for --alg ed25519")
			}
			return nil
		default:
			return UsageError(fmt.Sprintf("import key type mismatch: ed25519 requires an Ed25519 private key, got %T", privateKey), "provide an Ed25519 private key for --alg ed25519")
		}
	case piv.AlgX25519:
		switch key := privateKey.(type) {
		case *ecdh.PrivateKey:
			if key.Curve() != ecdh.X25519() {
				return UsageError("import key type mismatch: x25519 requires an X25519 private key", "provide an X25519 private key for --alg x25519")
			}
			return nil
		case *piv.OpaquePrivateKey:
			if key == nil || len(key.Raw) != 32 {
				return UsageError("import key type mismatch: x25519 requires a 32-byte raw seed", "provide a raw 32-byte seed (binary, hex, or base64) for --alg x25519")
			}
			return nil
		case piv.OpaquePrivateKey:
			if len(key.Raw) != 32 {
				return UsageError("import key type mismatch: x25519 requires a 32-byte raw seed", "provide a raw 32-byte seed (binary, hex, or base64) for --alg x25519")
			}
			return nil
		case []byte:
			if len(key) != 32 {
				return UsageError("import key type mismatch: x25519 requires a 32-byte raw seed", "provide a raw 32-byte seed (binary, hex, or base64) for --alg x25519")
			}
			return nil
		default:
			return UsageError(fmt.Sprintf("import key type mismatch: x25519 requires an X25519 private key, got %T", privateKey), "provide an X25519 private key for --alg x25519")
		}
	case piv.AlgMLDSA44, piv.AlgMLDSA65, piv.AlgMLDSA87, piv.AlgMLKEM512, piv.AlgMLKEM768, piv.AlgMLKEM1024:
		if err := piv.ValidateKeyImport(algorithm, privateKey, piv.PinPolicyDefault, piv.TouchPolicyDefault); err != nil {
			return UsageError(err.Error(), fmt.Sprintf("provide a seed-bearing PKCS #8 key or a raw seed for --alg %s", AlgorithmName(algorithm)))
		}
		return nil
	default:
		return UsageError("unsupported import algorithm", "use p256, p384, rsa1024, rsa2048, rsa3072, rsa4096, ed25519, x25519, mldsa44, mldsa65, mldsa87, mlkem512, mlkem768, or mlkem1024")
	}
}

// KeyDelete deletes a slot key.
func (s *MutationService) KeyDelete(ctx context.Context, request DeleteRequest, managementKey SecretRequest) (response Response, err error) {
	if err := validateKeyChangeSlot(request.Slot); err != nil {
		return Response{}, err
	}
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	if err := requireFusionForRetiredSlot(target.Runtime, request.Slot); err != nil {
		return Response{}, err
	}
	isFusion := fusionAdapter(target.Runtime) != nil
	deleter, ok := target.Runtime.Adapter.(adapters.KeyDeletionAdapter)
	if !ok {
		return Response{}, UnsupportedError("key deletion is not supported on the selected token", "inspect capabilities with piv info")
	}
	var needed bool
	var deletionPlan *adapters.KeyDeletionPlan
	if err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		if adapter, ok := runtime.Adapter.(adapters.KeyDeletionResultAdapter); ok {
			var plan adapters.KeyDeletionPlan
			var err error
			if planner, ok := adapter.(adapters.KeyDeletionOptionsAdapter); ok && request.AllowReplacement {
				plan, err = planner.PlanKeyDeletionWithOptions(runtime.Session, request.Slot, adapters.KeyDeletionOptions{AllowReplacement: true})
			} else {
				plan, err = adapter.PlanKeyDeletion(runtime.Session, request.Slot)
			}
			if err != nil {
				return keyDeletionError(err, request)
			}
			deletionPlan, needed = &plan, plan.Needed()
			return nil
		}
		var err error
		needed, err = keyDeletionNeeded(runtime, request)
		return err
	}); err != nil {
		return Response{}, err
	}
	if !needed {
		result := MutationResult{Action: "key-delete", Notes: []string{"key is already absent"}}
		outcome := adapters.KeyDeletionAlreadyAbsent
		if deletionPlan != nil && deletionPlan.Replacement != nil && deletionPlan.Replacement.AlreadyLogical {
			outcome = adapters.KeyDeletionAlreadyLogical
			result.Notes = []string{"slot still contains the confirmed replacement key"}
		}
		if request.DryRun {
			result.DryRun = true
			result.DeletionPlan = deletionPlan
			result.Plan = s.planner.Build(fmt.Sprintf("delete key from slot %s", SlotName(request.Slot)), nil, nil, result.Notes)
		} else if deletionPlan != nil {
			result.Deletion = &adapters.KeyDeletionResult{
				Strategy: deletionPlan.Strategy, Outcome: outcome, PrivateKeyState: deletionPlan.PrivateKeyState,
			}
		}
		response := Response{Command: "key-delete", Target: target.Summary, Result: result}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	credential := "management key"
	if !request.DryRun || (!isFusion && (deletionPlan == nil || deletionPlan.Replacement == nil)) {
		algorithmName, err := s.setManagementCredentials(target.Runtime, resolver, managementKey, 0)
		if err != nil {
			return Response{}, err
		}
		credential = fmt.Sprintf("management key (%s)", algorithmName)
	}
	var notes []string
	effects := []string{fmt.Sprintf("remove key material and any remaining public objects from slot %s", SlotName(request.Slot))}
	if deletionPlan != nil {
		effects = []string{fmt.Sprintf("%s in slot %s", keyDeletionDescription(deletionPlan.Strategy), SlotName(request.Slot))}
		replacement := deletionPlan.Replacement
		switch {
		case deletionPlan.Strategy == adapters.KeyDeletionNative && replacement != nil:
			effects = []string{fmt.Sprintf("try MOVE KEY in slot %s and clear public records on success", SlotName(request.Slot))}
			notes = append(notes, "GET METADATA omitted this slot's public key, so replacement is unavailable.")
		case deletionPlan.Strategy == adapters.KeyDeletionNativeOrReplacement && replacement != nil && replacement.MarkerStorageUnavailable:
			effects = []string{fmt.Sprintf("try MOVE KEY in slot %s and clear public records on success", SlotName(request.Slot))}
			notes = append(notes, "Replacement requires a fingerprint marker, and this slot's standalone storage is unavailable.")
		case deletionPlan.Strategy == adapters.KeyDeletionNativeOrReplacement:
			notes = append(notes, "If the card reports MOVE KEY as unsupported, replacement leaves a private key in the slot.")
			if deletionPlan.PrivateKeyState == adapters.SlotStateUnknown {
				notes = append(notes, "The slot's key identity is unobservable. Replacement may create a key in an empty slot.")
			}
		case deletionPlan.Strategy == adapters.KeyDeletionReplacement:
			notes = append(notes, "The slot will retain its confirmed replacement key.")
		}
	}
	if isFusion {
		notes = append(notes, fusionSlotClearNotes(request.Slot, request.DryRun, deletionPlan)...)
	}
	plan := s.planner.Build(
		fmt.Sprintf("delete key from slot %s", SlotName(request.Slot)),
		[]string{credential},
		effects,
		notes,
	)
	if request.DryRun {
		response := Response{Command: "key-delete", Target: target.Summary, Result: MutationResult{Action: "key-delete", DryRun: true, Plan: plan, DeletionPlan: deletionPlan}}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	if s.stderr != nil && !request.Global.NonInteractive && !request.Yes {
		for _, note := range notes {
			_, _ = fmt.Fprintln(s.stderr, note)
		}
	}
	if err := s.planner.Confirm(plan, request.Global.NonInteractive, request.Yes); err != nil {
		return Response{}, err
	}
	var deletion *adapters.KeyDeletionResult
	changed, err := target.withMutationTransaction(ctx, "key deletion", request.Slot, func(runtime *adapters.Runtime) (bool, error) {
		if adapter, ok := runtime.Adapter.(adapters.KeyDeletionResultAdapter); ok {
			result, err := adapter.ApplyPlannedKeyDeletion(runtime.Session, request.Slot, *deletionPlan)
			deletion = &result
			return result.Changed(), keyDeletionError(err, request)
		}
		if adapter, ok := runtime.Adapter.(adapters.KeyDeletionMutationAdapter); ok {
			changed, err := adapter.ApplyKeyDeletion(runtime.Session, request.Slot)
			return changed, keyDeletionError(err, request)
		}
		needed, err := keyDeletionNeeded(runtime, request)
		if err != nil || !needed {
			return false, err
		}
		if !adapterAuthenticatesManagedKeys(runtime.Adapter) {
			if err := runtime.AuthenticateManagementKey(); err != nil {
				return false, err
			}
		}
		err = deleter.DeleteKey(runtime.Session, request.Slot)
		return err == nil, err
	})
	if isFusion && err != nil {
		err = fusionSlotClearError(err, request.Slot)
	}
	if err != nil && !changed {
		return Response{}, err
	}
	result := MutationResult{Action: "key-delete", Changed: changed, Deletion: deletion}
	if !changed {
		result.Notes = []string{"key is already absent"}
	}
	response = Response{Command: "key-delete", Target: target.Summary, Result: result}
	response.traceLines = target.TraceLines()
	return response, err
}

func keyDeletionDescription(strategy adapters.KeyDeletionStrategy) string {
	switch strategy {
	case adapters.KeyDeletionNative:
		return "use native key deletion and clear remaining public objects"
	case adapters.KeyDeletionNativeOrReplacement:
		return "try MOVE KEY, or generate a P-256 replacement if the card reports MOVE KEY as unsupported, then clear remaining public records"
	case adapters.KeyDeletionVendorReset:
		return "use vendor slot reset to clear the key, certificate and public objects"
	case adapters.KeyDeletionPublicCleanup:
		return "clear remaining public objects from the empty private-key slot"
	case adapters.KeyDeletionReplacement:
		return "finish public cleanup for the confirmed replacement key"
	default:
		return "clear key material and public objects"
	}
}

func keyDeletionNeeded(runtime *adapters.Runtime, request DeleteRequest) (bool, error) {
	slot := request.Slot
	if adapter, ok := runtime.Adapter.(adapters.KeyDeletionMutationAdapter); ok {
		needed, err := adapter.KeyDeletionNeeded(runtime.Session, slot)
		return needed, keyDeletionError(err, request)
	}
	description, err := adapterslots.DescribeSlot(runtime, slot)
	if err != nil {
		return false, err
	}
	if err := errors.Join(description.PublicKeyError, description.KeyError, description.CertError, description.StandaloneKeyError); err != nil {
		return false, err
	}
	switch description.KeyState {
	case adapters.SlotStateAbsent:
		if description.CertState == adapters.SlotStatePresent || description.StandaloneKeyState == adapters.SlotStatePresent || description.ManagedKeyState == adapters.SlotStatePresent {
			return false, piv.ErrPublicKeyConflict
		}
		return false, nil
	case adapters.SlotStatePresent:
		return true, nil
	default:
		return false, keyDeletionError(adapters.ErrKeyDeletionStateUnknown, request)
	}
}

func keyDeletionError(err error, request DeleteRequest) error {
	if request.AllowReplacement && errors.Is(err, yubikey.ErrKeyDeletionUnsupported) {
		return UnsupportedError(err.Error(), "inspect the device and slot before retrying deletion", err)
	}
	if errors.Is(err, adapters.ErrKeyDeletionStateUnknown) {
		return InternalError(fmt.Sprintf("slot %s key state is unknown", SlotName(request.Slot)), "inspect slot state with piv slot show <slot>", err)
	}
	return err
}

// KeySign signs input data with a slot key. The --hash mode selects both
// the host hashing (hashInput) and the extended-RSA wire format: sha256
// hashes the payload and wraps the digest with DigestInfo, while none
// signs raw with PKCS#1 v1.5 type-1 padding but no DigestInfo (ykman
// _pad_message semantics).
func (s *MutationService) KeySign(ctx context.Context, request SignRequest) (response Response, err error) {
	if err := rejectAttestationSlot(request.Slot); err != nil {
		return Response{}, err
	}
	resolver := s.resolver(request.Global)
	payload, err := ReadInputFile(request.InputPath, s.input)
	if err != nil {
		return Response{}, err
	}
	payload, err = hashInput(payload, request.Hash)
	if err != nil {
		return Response{}, err
	}
	hashMode, err := signHashMode(request.Hash)
	if err != nil {
		return Response{}, err
	}
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	metadata, err := adapters.ResolveKeyMetadata(target.Runtime, request.Slot)
	if err != nil {
		return Response{}, err
	}
	policy := adapters.DeriveSignAuthorization(metadata)
	publicKey, err := readPublicKey(target.Runtime, request.Slot)
	if err != nil {
		return Response{}, err
	}
	algorithm, _, err := InferPublicKeyAlgorithm(publicKey)
	if err != nil {
		return Response{}, err
	}
	var pin string
	if shouldPromptPINForSign(policy, request.UsePIN) {
		pin, err = resolver.ResolveString(request.PIN)
		if err != nil {
			return Response{}, err
		}
	}
	signature, cleanupWarning, err := target.runSlotPrivateOperation(ctx, algorithm, pin, func(client *piv.Client) ([]byte, error) {
		return client.Sign(algorithm, request.Slot, payload, hashMode)
	})
	if err != nil {
		return Response{}, err
	}
	response, err = s.binaryArtifactResponse(target, "key-sign", "signature", request.Encoding, request.Out, signature, request.Global.JSON)
	if err == nil && cleanupWarning != nil {
		response.Warnings = append(response.Warnings, *cleanupWarning)
	}
	return response, err
}

// KeyChallenge runs GENERAL AUTHENTICATE with a supplied challenge. X25519
// slots perform ECDH key agreement instead: the challenge hex carries the
// 32-byte peer public key and the response is the 32-byte shared secret
// (kind "ecdh-secret"). ML-KEM slots decapsulate instead: the challenge hex
// carries the variant-sized ciphertext (768/1088/1568 bytes for
// ML-KEM-512/768/1024) and the response is the 32-byte shared secret (kind
// "kem-secret"); encapsulation stays host-side.
func (s *MutationService) KeyChallenge(ctx context.Context, request ChallengeRequest) (response Response, err error) {
	if err := rejectAttestationSlot(request.Slot); err != nil {
		return Response{}, err
	}
	resolver := s.resolver(request.Global)
	challenge, err := hex.DecodeString(strings.TrimSpace(strings.ReplaceAll(request.ChallengeHex, " ", "")))
	if err != nil || len(challenge) == 0 {
		return Response{}, UsageError("invalid challenge hex", "provide challenge bytes through --challenge-hex")
	}
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	publicKey, err := readPublicKey(target.Runtime, request.Slot)
	if err != nil {
		return Response{}, err
	}
	algorithm, _, err := InferPublicKeyAlgorithm(publicKey)
	if err != nil {
		return Response{}, err
	}
	if algorithm == piv.AlgX25519 {
		if len(challenge) != 32 {
			return Response{}, UsageError(fmt.Sprintf("invalid ECDH peer key length %d, must be 32 bytes", len(challenge)), "provide the 32-byte peer public key through --challenge-hex")
		}
		if request.UsePIN {
			pin, resolveErr := resolver.ResolveString(request.PIN)
			if resolveErr != nil {
				return Response{}, resolveErr
			}
			if err := target.Session.Client.VerifyPIN(pin); err != nil {
				return Response{}, err
			}
		}
		secret, err := target.Session.Client.CalculateSecret(request.Slot, challenge)
		if err != nil {
			return Response{}, err
		}
		return s.binaryArtifactResponse(target, "key-challenge", "ecdh-secret", request.Encoding, request.Out, secret, request.Global.JSON)
	}
	if piv.IsMLKEMAlgorithm(algorithm) {
		ciphertextLen, ok := piv.MLKEMCiphertextLength(algorithm)
		if !ok || len(challenge) != ciphertextLen {
			return Response{}, UsageError(fmt.Sprintf("invalid KEM ciphertext length %d for %s, must be %d bytes", len(challenge), AlgorithmName(algorithm), ciphertextLen), "provide the encapsulation ciphertext through --challenge-hex")
		}
		if request.UsePIN {
			pin, resolveErr := resolver.ResolveString(request.PIN)
			if resolveErr != nil {
				return Response{}, resolveErr
			}
			if err := target.Session.Client.VerifyPIN(pin); err != nil {
				return Response{}, err
			}
		}
		secret, err := decapsulateSecret(target.Runtime, algorithm, request.Slot, challenge)
		if err != nil {
			return Response{}, err
		}
		return s.binaryArtifactResponse(target, "key-challenge", "kem-secret", request.Encoding, request.Out, secret, request.Global.JSON)
	}
	var pin string
	if request.UsePIN {
		pin, err = resolver.ResolveString(request.PIN)
		if err != nil {
			return Response{}, err
		}
	}
	responseData, cleanupWarning, err := target.runSlotPrivateOperation(ctx, algorithm, pin, func(client *piv.Client) ([]byte, error) {
		return client.Authenticate(algorithm, request.Slot, challenge)
	})
	if err != nil {
		return Response{}, err
	}
	response, err = s.binaryArtifactResponse(target, "key-challenge", "challenge-response", request.Encoding, request.Out, responseData, request.Global.JSON)
	if err == nil && cleanupWarning != nil {
		response.Warnings = append(response.Warnings, *cleanupWarning)
	}
	return response, err
}

// PINVerify verifies the card PIN.
func (s *MutationService) PINVerify(ctx context.Context, request PINVerifyRequest) (response Response, err error) {
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	pin, err := resolver.ResolveString(request.PIN)
	if err != nil {
		return Response{}, err
	}
	if err := target.Session.Client.VerifyPIN(pin); err != nil {
		return Response{}, err
	}
	response = Response{Command: "pin-verify", Target: target.Summary, Result: VerificationResult{Subject: "pin", Verified: true}}
	response.traceLines = target.TraceLines()
	return response, nil
}

// PINChange changes the current PIN.
func (s *MutationService) PINChange(ctx context.Context, request PINChangeRequest) (response Response, err error) {
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	oldPIN, err := resolver.ResolveString(request.OldPIN)
	if err != nil {
		return Response{}, err
	}
	newPIN, err := resolver.ResolveString(request.NewPIN)
	if err != nil {
		return Response{}, err
	}
	if err := adaptersadmin.ChangePIN(target.Runtime, oldPIN, newPIN); err != nil {
		return Response{}, err
	}
	response = Response{Command: "pin-change", Target: target.Summary, Result: MutationResult{Action: "pin-change", Changed: true}}
	response.traceLines = target.TraceLines()
	return response, nil
}

// PINUnblock resets the PIN using the PUK.
func (s *MutationService) PINUnblock(ctx context.Context, request PINUnblockRequest) (response Response, err error) {
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	puk, err := resolver.ResolveString(request.PUK)
	if err != nil {
		return Response{}, err
	}
	newPIN, err := resolver.ResolveString(request.NewPIN)
	if err != nil {
		return Response{}, err
	}
	if err := adaptersadmin.UnblockPIN(target.Runtime, puk, newPIN); err != nil {
		return Response{}, err
	}
	response = Response{Command: "pin-unblock", Target: target.Summary, Result: MutationResult{Action: "pin-unblock", Changed: true}}
	response.traceLines = target.TraceLines()
	return response, nil
}

// PUKChange changes the current PUK.
func (s *MutationService) PUKChange(ctx context.Context, request PUKChangeRequest) (response Response, err error) {
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	oldPUK, err := resolver.ResolveString(request.OldPUK)
	if err != nil {
		return Response{}, err
	}
	newPUK, err := resolver.ResolveString(request.NewPUK)
	if err != nil {
		return Response{}, err
	}
	if err := adaptersadmin.ChangePUK(target.Runtime, oldPUK, newPUK); err != nil {
		return Response{}, err
	}
	response = Response{Command: "puk-change", Target: target.Summary, Result: MutationResult{Action: "puk-change", Changed: true}}
	response.traceLines = target.TraceLines()
	return response, nil
}

// MGMVerify verifies the supplied management key.
func (s *MutationService) MGMVerify(ctx context.Context, request MGMVerifyRequest) (response Response, err error) {
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	_, err = s.setManagementCredentials(target.Runtime, resolver, request.Key, request.Algorithm)
	if err != nil {
		return Response{}, err
	}
	var algorithmName string
	if err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		if err := runtime.AuthenticateManagementKey(); err != nil {
			return err
		}
		algorithmName = AlgorithmName(runtime.Session.ManagementAlgorithm)
		return nil
	}); err != nil {
		return Response{}, err
	}
	response = Response{Command: "mgm-verify", Target: target.Summary, Result: VerificationResult{Subject: "management-key", Verified: true, Algorithm: algorithmName}}
	response.traceLines = target.TraceLines()
	return response, nil
}

// MGMRotate rotates the management key.
func (s *MutationService) MGMRotate(ctx context.Context, request MGMRotateRequest) (response Response, err error) {
	resolver := s.resolver(request.Global)
	if request.NewAlgorithm == 0 {
		return Response{}, UsageError("a new management key algorithm is required", "rerun with --new-alg aes128, aes192, aes256, or 3des")
	}
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	currentAlgorithmName, err := s.setManagementCredentials(target.Runtime, resolver, request.CurrentKey, request.Algorithm)
	if err != nil {
		return Response{}, err
	}
	if err := target.Session.ValidateManagementCredentials(); err != nil {
		return Response{}, UsageError("current management key: "+err.Error(), "check the key and --alg")
	}
	newKey, err := resolver.ResolveManagementKey(request.NewKey)
	if err != nil {
		return Response{}, err
	}
	if err := piv.ValidateManagementKey(request.NewAlgorithm, newKey); err != nil {
		return Response{}, UsageError("new management key: "+err.Error(), "check the key and --new-alg")
	}
	if err := adaptersadmin.PreflightManagementKeyChange(ctx, target.Runtime, request.NewAlgorithm, newKey, request.RequireTouch); err != nil {
		return Response{}, err
	}
	plan := s.planner.Build(
		"rotate the management key",
		[]string{fmt.Sprintf("current management key (%s)", currentAlgorithmName), fmt.Sprintf("new management key (%s)", request.NewAlgorithmName)},
		[]string{fmt.Sprintf("replace the management key with a %s credential", request.NewAlgorithmName)},
		nil,
	)
	if request.DryRun {
		response := Response{Command: "mgm-rotate", Target: target.Summary, Result: MutationResult{Action: "mgm-rotate", DryRun: true, Plan: plan, Algorithm: request.NewAlgorithmName}}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	if err := s.planner.Confirm(plan, request.Global.NonInteractive, request.Yes); err != nil {
		return Response{}, err
	}
	if err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		return adaptersadmin.ChangeManagementKeyWithTouch(runtime, request.NewAlgorithm, newKey, request.RequireTouch)
	}); err != nil {
		var endErr *piv.TransactionEndError
		if errors.As(err, &endErr) && endErr.CallbackSucceeded {
			err = &adapters.ManagementKeyMutationError{Stage: "transaction cleanup", Verified: true, Err: err}
		}
		return Response{}, err
	}
	response = Response{Command: "mgm-rotate", Target: target.Summary, Result: MutationResult{Action: "mgm-rotate", Changed: true, Algorithm: request.NewAlgorithmName}}
	response.traceLines = target.TraceLines()
	return response, nil
}

// SetupInit initializes the selected token using application defaults.
func (s *MutationService) SetupInit(ctx context.Context, request SetupInitRequest) (response Response, err error) {
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	requirements, err := describeInitialization(target.Runtime)
	if err != nil {
		return Response{}, err
	}
	algorithmName, err := s.setManagementCredentials(target.Runtime, resolver, request.ManagementKey, 0)
	if err != nil {
		return Response{}, err
	}
	plan := s.planner.Build(
		"initialize the token",
		[]string{fmt.Sprintf("management key (%s)", algorithmName)},
		[]string{"clear token containers", "provision identity objects"},
		descriptionsFromFields(requirements.Fields),
	)
	if request.DryRun {
		response := Response{Command: "setup-init", Target: target.Summary, Result: MutationResult{Action: "setup-init", DryRun: true, Plan: plan}}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	if err := s.planner.Confirm(plan, request.Global.NonInteractive, request.Yes); err != nil {
		return Response{}, err
	}
	var result *adapters.InitializationResult
	if err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		var err error
		result, err = initializeToken(runtime, adapters.InitializeTokenParams{ClearContainers: true, ProvisionIdentity: true})
		return err
	}); err != nil {
		return Response{}, err
	}
	response = Response{Command: "setup-init", Target: target.Summary, Result: MutationResult{Action: "setup-init", Changed: true, Steps: result.Steps, Notes: result.Notes}}
	if len(result.APDULog) > 0 {
		response.traceLines = result.APDULog
	} else {
		response.traceLines = target.TraceLines()
	}
	return response, nil
}

// SetupReset resets the selected token.
func (s *MutationService) SetupReset(ctx context.Context, request SetupResetRequest) (response Response, err error) {
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	requirements, err := adaptersadmin.DescribeReset(target.Runtime)
	if err != nil {
		return Response{}, err
	}
	credentials := make([]string, 0, 2)
	notes := descriptionsFromFields(requirements.Fields)
	params := adapters.ResetTokenParams{}
	if requiresManagementKey(target.Runtime) {
		algorithmName, resolveErr := s.setManagementCredentials(target.Runtime, resolver, request.ManagementKey, 0)
		if resolveErr != nil {
			return Response{}, resolveErr
		}
		credentials = append(credentials, fmt.Sprintf("management key (%s)", algorithmName))
	}
	if requirements.RequiresPUK {
		puk, resolveErr := resolver.ResolveString(request.PUK)
		if resolveErr != nil {
			return Response{}, resolveErr
		}
		params.PUK = puk
		credentials = append(credentials, "PUK")
	}
	plan := s.planner.Build("reset the token", credentials, []string{"clear PIV application state and vendor metadata"}, notes)
	if request.DryRun {
		response := Response{Command: "setup-reset", Target: target.Summary, Result: MutationResult{Action: "setup-reset", DryRun: true, Plan: plan}}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	if err := s.planner.Confirm(plan, request.Global.NonInteractive, request.Yes); err != nil {
		return Response{}, err
	}
	if err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
		return adaptersadmin.ResetToken(runtime, params)
	}); err != nil {
		return Response{}, err
	}
	result := MutationResult{Action: "setup-reset", Changed: true}
	if provider, ok := target.Runtime.Adapter.(adapters.ResetDefaultsAdapter); ok {
		defaults := provider.ResetDefaults()
		result.resetDefaults = &defaults
	}
	response = Response{Command: "setup-reset", Target: target.Summary, Result: result}
	response.traceLines = target.TraceLines()
	return response, nil
}

// SetupResetSlot resets one slot.
func (s *MutationService) SetupResetSlot(ctx context.Context, request SetupResetSlotRequest) (response Response, err error) {
	if err := validateKeyChangeSlot(request.Slot); err != nil {
		return Response{}, err
	}
	resolver := s.resolver(request.Global)
	target, err := s.targets.Resolve(ctx, request.Global)
	if err != nil {
		return Response{}, err
	}
	// attachResolveTrace carries the collected APDU/operation trace on every
	// failure below so diagnostics reach stderr (or the trace file) instead
	// of being dropped with the empty error response.
	defer func() {
		if err != nil {
			err = WithTrace(err, target.TraceLines())
		}
	}()
	defer func() { _ = target.Close() }()

	if err := requireFusionForRetiredSlot(target.Runtime, request.Slot); err != nil {
		return Response{}, err
	}
	if _, ok := target.Runtime.Adapter.(adapters.SlotResetAdapter); !ok {
		return Response{}, UnsupportedError("slot reset is not supported on the selected token", "inspect capabilities with piv info")
	}
	fusion := fusionAdapter(target.Runtime)
	var deletionPlan *adapters.KeyDeletionPlan
	if fusion != nil && piv.IsRetiredSlot(request.Slot) {
		if err := target.withTransaction(ctx, func(runtime *adapters.Runtime) error {
			plan, err := fusion.PlanKeyDeletion(runtime.Session, request.Slot)
			if err == nil {
				deletionPlan = &plan
			}
			return err
		}); err != nil {
			return Response{}, err
		}
	}
	credential := "management key"
	if !request.DryRun || fusion == nil {
		algorithmName, err := s.setManagementCredentials(target.Runtime, resolver, request.ManagementKey, 0)
		if err != nil {
			return Response{}, err
		}
		credential = fmt.Sprintf("management key (%s)", algorithmName)
	}
	var notes []string
	if fusion != nil {
		notes = fusionSlotClearNotes(request.Slot, request.DryRun, deletionPlan)
		notes = append(notes, "The Fusion v4.00 hardware qualification run skipped its planned slot reset.")
	}
	plan := s.planner.Build(
		fmt.Sprintf("reset slot %s", SlotName(request.Slot)),
		[]string{credential},
		[]string{fmt.Sprintf("remove the key, certificate and public objects from slot %s", SlotName(request.Slot))},
		notes,
	)
	if request.DryRun {
		response := Response{Command: "setup-reset-slot", Target: target.Summary, Result: MutationResult{Action: "setup-reset-slot", DryRun: true, Plan: plan, DeletionPlan: deletionPlan}}
		response.traceLines = target.TraceLines()
		return response, nil
	}
	if s.stderr != nil && !request.Global.NonInteractive && !request.Yes {
		for _, note := range notes {
			_, _ = fmt.Fprintln(s.stderr, note)
		}
	}
	if err := s.planner.Confirm(plan, request.Global.NonInteractive, request.Yes); err != nil {
		return Response{}, err
	}
	var deletion *adapters.KeyDeletionResult
	changed, err := target.withMutationTransaction(ctx, "slot reset", request.Slot, func(runtime *adapters.Runtime) (bool, error) {
		if adapter, ok := runtime.Adapter.(adapters.SlotResetResultAdapter); ok {
			result, err := adapter.ResetSlotWithResult(runtime.Session, request.Slot)
			deletion = &result
			return result.Changed(), err
		}
		if !adapterAuthenticatesManagedKeys(runtime.Adapter) {
			if err := runtime.AuthenticateManagementKey(); err != nil {
				return false, err
			}
		}
		err := adaptersadmin.ResetSlot(runtime, request.Slot)
		return err == nil, err
	})
	if fusion != nil && err != nil {
		err = fusionSlotClearError(err, request.Slot)
	}
	if err != nil && !changed {
		return Response{}, err
	}
	response = Response{Command: "setup-reset-slot", Target: target.Summary, Result: MutationResult{Action: "setup-reset-slot", Changed: changed, Deletion: deletion}}
	response.traceLines = target.TraceLines()
	return response, err
}

func (s *MutationService) setManagementCredentials(runtime *adapters.Runtime, resolver *CredentialResolver, request SecretRequest, explicitAlgorithm byte) (string, error) {
	key, err := resolver.ResolveManagementKey(request)
	if err != nil {
		return "", err
	}
	algorithm := explicitAlgorithm
	if algorithm == 0 && len(key) != 24 {
		// Only unambiguous key lengths can be resolved without applet I/O.
		resolved, resolveErr := adapters.ResolveManagementKeyAlgorithm(nil, nil, key)
		if resolveErr != nil {
			return "", resolveErr
		}
		algorithm = resolved
	}
	runtime.Session.ManagementAlgorithm = algorithm
	runtime.Session.ManagementKey = append([]byte(nil), key...)
	if algorithm == 0 {
		return "24 bytes", nil
	}
	return AlgorithmName(algorithm), nil
}

func (s *MutationService) binaryArtifactResponse(target *ResolvedTarget, command string, kind string, encoding string, out string, data []byte, jsonMode bool) (response Response, err error) {
	encoded, effectiveEncoding, err := EncodeBinary(data, encoding)
	if err != nil {
		return Response{}, err
	}
	result := ArtifactResult{Kind: kind, Encoding: effectiveEncoding, Size: len(encoded)}
	warnings := make([]Warning, 0)
	if out != "" {
		if err := os.WriteFile(out, encoded, 0o644); err != nil {
			return Response{}, IOError("unable to write output file", "check the output path and permissions", err)
		}
		result.Path = out
	} else if jsonMode {
		if effectiveEncoding == "raw" {
			result.Data = base64.StdEncoding.EncodeToString(data)
			result.Encoding = "base64"
			warnings = append(warnings, Warning{Code: "raw-json-coercion", Message: "raw output is encoded as base64 in JSON mode"})
		} else {
			result.Data = strings.TrimSpace(string(encoded))
		}
	} else {
		result.Data = strings.TrimSpace(string(encoded))
	}
	response = Response{Command: command, Target: target.Summary, Result: result, Warnings: warnings}
	if out == "" {
		response.rawOutput = encoded
	}
	response.traceLines = target.TraceLines()
	return response, nil
}

func hashInput(data []byte, mode string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "none":
		return data, nil
	case "sha256":
		hashed := sha256.Sum256(data)
		return hashed[:], nil
	default:
		return nil, UsageError(fmt.Sprintf("unsupported hash mode %q", mode), "use none or sha256")
	}
}

// signHashMode maps the CLI --hash flag to the explicit extended-RSA wire
// format: none pads raw PKCS#1 v1.5 type-1 without DigestInfo, sha256 wraps
// the hashed digest with DigestInfo. The mode is ignored for non-extended
// algorithms but is still threaded explicitly so a 32-byte raw payload is
// never confused with a digest.
func signHashMode(mode string) (piv.RSASignHashMode, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "none":
		return piv.RSASignHashNone, nil
	case "sha256":
		return piv.RSASignHashSHA256, nil
	default:
		return piv.RSASignHashNone, UsageError(fmt.Sprintf("unsupported hash mode %q", mode), "use none or sha256")
	}
}

func descriptionsFromFields(fields []adapters.InitializationField) []string {
	result := make([]string, 0, len(fields))
	for _, field := range fields {
		if field.Description != "" {
			result = append(result, field.Description)
		}
	}
	return result
}

func requiresManagementKey(runtime *adapters.Runtime) bool {
	if runtime == nil || runtime.Adapter == nil {
		return false
	}
	return runtime.Adapter.Name() == "safenet"
}

// requiresCertificateManagementAuth reports whether certificate writes on
// the selected token require management authentication. YubiKey and SafeNet
// adapters authenticate inside Put/DeleteCertificate; the standard transport
// writes the object directly, preserving its credential-free behavior.
func requiresCertificateManagementAuth(runtime *adapters.Runtime) bool {
	if runtime == nil || runtime.Adapter == nil {
		return false
	}
	if _, ok := runtime.Adapter.(adapters.CertificateMutationAdapter); ok {
		return true
	}
	switch runtime.Adapter.Name() {
	case "yubikey", "safenet":
		return true
	default:
		return false
	}
}

// resolveCertificateCredentials runs before the transaction because credentials
// may be read from a terminal or stdin.
func (s *MutationService) resolveCertificateCredentials(runtime *adapters.Runtime, global GlobalOptions, request SecretRequest) error {
	if !requiresCertificateManagementAuth(runtime) {
		return nil
	}
	resolver := s.resolver(global)
	_, err := s.setManagementCredentials(runtime, resolver, request, 0)
	return err
}

func authenticateCertificateMutation(runtime *adapters.Runtime) error {
	if requiresCertificateManagementAuth(runtime) {
		return runtime.AuthenticateManagementKey()
	}
	return nil
}

func (s *MutationService) resolver(global GlobalOptions) *CredentialResolver {
	interactive := !global.NonInteractive && IsInteractiveInput(s.input)
	return NewCredentialResolver(s.input, s.stderr, interactive)
}
