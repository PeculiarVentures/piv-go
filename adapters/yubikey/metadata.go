package yubikey

import (
	"context"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/internal/credential"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrAESManagementKeyRequiresNewerFirmware reports that the YubiKey firmware
// is older than the first release with AES management key support.
var ErrAESManagementKeyRequiresNewerFirmware = fmt.Errorf("%w: AES requires YubiKey firmware 5.4.2 or later", adapters.ErrManagementKeyChangeUnsupported)

// ManagementKeyAlgorithm resolves the active YubiKey management key algorithm.
func (a *Adapter) ManagementKeyAlgorithm(session *adapters.Session, key []byte) (byte, error) {
	if err := requireSessionClient(session); err != nil {
		return 0, err
	}

	switch len(key) {
	case 16:
		session.Observe(adapters.LogLevelDebug, a, "management-key-algorithm", "selected AES-128 from key length")
		return piv.AlgAES128, nil
	case 24:
		session.Observe(adapters.LogLevelDebug, a, "management-key-algorithm", "reading YubiKey management metadata for 24-byte key")
		metadata, err := readManagementKeyMetadata(session.Client, false)
		if isMetadataUnsupported(err) {
			session.Observe(adapters.LogLevelDebug, a, "management-key-algorithm", "GET METADATA is unsupported; using 3DES for 24-byte key")
			return piv.Alg3DES, nil
		}
		if err != nil {
			return 0, fmt.Errorf("yubikey: read management key algorithm: %w", err)
		}
		if metadata.Algorithm != piv.Alg3DES && metadata.Algorithm != piv.AlgAES192 {
			return 0, fmt.Errorf("yubikey: 24-byte management key does not match algorithm 0x%02X", metadata.Algorithm)
		}
		session.Observe(adapters.LogLevelDebug, a, "management-key-algorithm", "resolved management key algorithm 0x%02X from metadata", metadata.Algorithm)
		return metadata.Algorithm, nil
	case 32:
		session.Observe(adapters.LogLevelDebug, a, "management-key-algorithm", "selected AES-256 from key length")
		return piv.AlgAES256, nil
	default:
		return 0, fmt.Errorf("yubikey: unsupported management key length %d", len(key))
	}
}

// Version returns the version reported by PIV GET VERSION (INS 0xFD).
//
// On YubiKey NEO this can be the PIV applet version (for example 1.0.4),
// distinct from device firmware and OTP status. Use OTPStatusVersion for a
// capability hint and avoid presenting this value as device firmware.
func (a *Adapter) Version(session *adapters.Session) (string, error) {
	return a.PIVVersion(session)
}

// PIVVersion explicitly names the source of the version returned by Version.
// It reads GET VERSION from the selected PIV applet without reselecting it
// or affecting PIN and management-key authentication.
func (a *Adapter) PIVVersion(session *adapters.Session) (string, error) {
	if err := requireSessionClient(session); err != nil {
		return "", err
	}
	session.Observe(adapters.LogLevelDebug, a, "read-version", "reading YubiKey PIV GET VERSION")
	return readVersion(session.Client)
}

// ValidateManagementKeyChange checks YubiKey support for the explicit new key.
func (a *Adapter) ValidateManagementKeyChange(ctx context.Context, session *adapters.Session, algorithm byte, key []byte) error {
	if err := piv.ValidateManagementKey(algorithm, key); err != nil {
		return fmt.Errorf("new management key: %w", err)
	}
	if algorithm == piv.Alg3DES {
		return nil
	}
	return session.WithTransactionContext(ctx, a.checkAESManagementKeySupport)
}

func (a *Adapter) checkAESManagementKeySupport(session *adapters.Session) error {
	version, err := a.PIVVersion(session)
	if err != nil {
		return fmt.Errorf("read YubiKey PIV version for management key rotation: %w", err)
	}
	parts, err := parseFirmwareVersion(version)
	if err != nil {
		return err
	}
	// Major version zero is a preview placeholder. A NEO PIV applet also
	// reports a different version from the device, but neither supports AES.
	if parts[0] > 0 && (parts[0] < 5 || parts[0] == 5 && (parts[1] < 4 || parts[1] == 4 && parts[2] < 2)) {
		return fmt.Errorf("%w (PIV version %s)", ErrAESManagementKeyRequiresNewerFirmware, version)
	}
	return nil
}

// ChangeManagementKey updates the active YubiKey management key.
func (a *Adapter) ChangeManagementKey(session *adapters.Session, newAlgorithm byte, newKey []byte) error {
	return a.ChangeManagementKeyWithTouch(session, newAlgorithm, newKey, false)
}

// ChangeManagementKeyWithTouch updates the active YubiKey management key,
// requesting touch confirmation for management operations when requireTouch
// is true. It keeps PIV selected in one transaction for authentication,
// writing, and verification with the new key.
func (a *Adapter) ChangeManagementKeyWithTouch(session *adapters.Session, newAlgorithm byte, newKey []byte, requireTouch bool) (err error) {
	tracker := operation.New(piv.OperationChangeManagementKey)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()
	if err := requireSessionClient(session); err != nil {
		return err
	}
	if newAlgorithm != 0 {
		if err := piv.ValidateManagementKey(newAlgorithm, newKey); err != nil {
			return fmt.Errorf("new management key: %w", err)
		}
	}
	if err := session.ValidateManagementCredentials(); err != nil {
		return fmt.Errorf("current management key: %w", err)
	}
	err = withSelectedPIV(session, tracker, func(scoped *adapters.Session) error {
		if err := a.changeManagementKey(scoped, tracker, newAlgorithm, newKey, requireTouch); err != nil {
			return err
		}
		tracker.Confirm()
		session.ManagementAlgorithm = scoped.ManagementAlgorithm
		session.ManagementKey = scoped.ManagementKey
		return nil
	})
	if end, ok := err.(*piv.TransactionEndError); ok && end.CallbackSucceeded {
		tracker.SetStage("end")
		return &adapters.ManagementKeyMutationError{Stage: "transaction cleanup", Verified: true, Err: err}
	}
	return err
}

func (a *Adapter) changeManagementKey(session *adapters.Session, tracker *operation.Tracker, newAlgorithm byte, newKey []byte, requireTouch bool) error {
	tracker.SetStage("preflight")
	session.Observe(adapters.LogLevelInfo, a, "change-management-key", "starting YubiKey management key rotation")
	if newAlgorithm == 0 {
		session.Observe(adapters.LogLevelDebug, a, "change-management-key", "resolving management key algorithm from new key material")
		algorithm, err := a.ManagementKeyAlgorithm(session, newKey)
		if err != nil {
			return err
		}
		newAlgorithm = algorithm
		if err := piv.ValidateManagementKey(newAlgorithm, newKey); err != nil {
			return fmt.Errorf("new management key: %w", err)
		}
	}
	if newAlgorithm != piv.Alg3DES {
		if err := a.checkAESManagementKeySupport(session); err != nil {
			return err
		}
	}
	tracker.SetStage("authenticate current management key")
	session.Observe(adapters.LogLevelDebug, a, "change-management-key", "authenticating current management key")
	// Current-key inference updates its session. Publish new credentials to
	// the caller's session only after the write has been verified.
	if err := session.Clone().AuthenticateManagementKey(a); err != nil {
		if rejection, ok := err.(*piv.CredentialRejectedError); ok {
			rejection.Step = piv.CredentialStepCurrentManagementKey
		}
		return fmt.Errorf("authenticate current management key: %w", err)
	}
	session.Observe(adapters.LogLevelInfo, a, "change-management-key", "writing YubiKey management key metadata and value")
	if err := setManagementKey(session.Client, newAlgorithm, newKey, requireTouch); err != nil {
		if internalutil.CardWriteMayHaveChanged(err) {
			return &adapters.ManagementKeyMutationError{Stage: "write", Err: err}
		}
		return err
	}
	tracker.SetStage("verification")
	session.Observe(adapters.LogLevelDebug, a, "change-management-key", "verifying the new management key")
	if err := session.Client.AuthenticateManagementKeyWithAlgorithm(newAlgorithm, newKey); err != nil {
		if sw, direct := credential.ManagementResponseStatus(err); direct {
			err = a.ClassifyManagementKeyRejection(sw, piv.CredentialStepNewManagementKey, err)
		}
		return &adapters.ManagementKeyMutationError{Stage: "verification", Err: err}
	}
	session.ManagementAlgorithm = newAlgorithm
	session.ManagementKey = append([]byte(nil), newKey...)
	session.Observe(adapters.LogLevelInfo, a, "change-management-key", "completed YubiKey management key rotation")
	return nil
}

func readMetadataValues(client *piv.Client, reference byte, recoverDefaultFlag bool) (map[uint][]byte, error) {
	return readMetadataForStep(client, reference, recoverDefaultFlag, operation.Step{Role: operation.Read, Slot: reference})
}

func readMetadataForStep(client *piv.Client, reference byte, recoverDefaultFlag bool, step operation.Step) (map[uint][]byte, error) {
	return readMetadata(operationbridge.WithOperationStep(client, step), reference, recoverDefaultFlag)
}

func readMetadata(client *piv.Client, reference byte, recoverDefaultFlag bool) (map[uint][]byte, error) {
	cmd := &iso7816.Command{
		Cla: 0x00,
		Ins: yubiKeyInsGetMetadata,
		P1:  0x00,
		P2:  reference,
		Le:  -1,
	}
	resp, err := client.ExecuteChecked(cmd)
	if err != nil {
		return nil, err
	}
	tlvs, err := iso7816.ParseAllTLV(resp.Data)
	if err != nil {
		return nil, fmt.Errorf("yubikey: parse metadata: %w: %w", piv.ErrMalformedPublicObject, err)
	}
	values := make(map[uint][]byte, len(tlvs))
	for _, tlv := range tlvs {
		if _, duplicate := values[tlv.Tag]; duplicate && tlv.Tag >= yubiKeyMetadataTagAlgorithm && tlv.Tag <= yubiKeyMetadataTagRetries {
			if recoverDefaultFlag && tlv.Tag == yubiKeyMetadataTagIsDefault {
				// A present tag with a nil value decodes as malformed.
				values[tlv.Tag] = nil
				continue
			}
			return nil, fmt.Errorf("yubikey: duplicate metadata tag 0x%02X: %w", tlv.Tag, piv.ErrMalformedPublicObject)
		}
		// ParseAllTLV already owns a copy of each value.
		values[tlv.Tag] = tlv.Value
	}
	return values, nil
}

func decodeDefaultFlag(values map[uint][]byte) (piv.DefaultState, piv.DefaultReason) {
	flag, ok := values[yubiKeyMetadataTagIsDefault]
	if !ok {
		return piv.DefaultUnknown, piv.DefaultReasonTagMissing
	}
	if len(flag) != 1 || flag[0] > 1 {
		return piv.DefaultUnknown, piv.DefaultReasonMalformed
	}
	if flag[0] == 0 {
		return piv.DefaultChanged, piv.DefaultReasonNone
	}
	return piv.DefaultFactory, piv.DefaultReasonNone
}

func readVersion(client *piv.Client) (string, error) {
	cmd := &iso7816.Command{
		Cla: 0x00,
		Ins: yubiKeyInsGetVersion,
		P1:  0x00,
		P2:  0x00,
		Le:  -1,
	}
	resp, err := operationbridge.WithOperationStep(client, operation.Step{Role: operation.Read}).ExecuteChecked(cmd)
	if err != nil {
		return "", err
	}
	if len(resp.Data) < 3 {
		return "", fmt.Errorf("yubikey: short version response")
	}
	return fmt.Sprintf("%d.%d.%d", resp.Data[0], resp.Data[1], resp.Data[2]), nil
}

func readManagementKeyMetadata(client *piv.Client, recoverDefaultFlag bool) (yubiKeyManagementMetadata, error) {
	values, err := readMetadataValues(client, byte(piv.SlotManagement), recoverDefaultFlag)
	if err != nil {
		return yubiKeyManagementMetadata{}, err
	}
	algorithm := values[yubiKeyMetadataTagAlgorithm]
	if len(algorithm) != 1 {
		return yubiKeyManagementMetadata{}, fmt.Errorf("yubikey: incomplete management key metadata: %w", piv.ErrMalformedPublicObject)
	}
	switch algorithm[0] {
	case piv.Alg3DES, piv.AlgAES128, piv.AlgAES192, piv.AlgAES256:
	default:
		return yubiKeyManagementMetadata{}, fmt.Errorf("yubikey: unknown management key algorithm 0x%02X: %w", algorithm[0], piv.ErrMalformedPublicObject)
	}
	metadata := yubiKeyManagementMetadata{Algorithm: algorithm[0]}
	if policy, ok := values[yubiKeyMetadataTagPolicy]; ok {
		if len(policy) != 2 {
			return yubiKeyManagementMetadata{}, fmt.Errorf("yubikey: invalid management key policy: %w", piv.ErrMalformedPublicObject)
		}
		metadata.TouchPolicy = policy[1]
	}
	metadata.DefaultState, metadata.DefaultReason = decodeDefaultFlag(values)
	if !recoverDefaultFlag && metadata.DefaultReason == piv.DefaultReasonMalformed {
		return yubiKeyManagementMetadata{}, fmt.Errorf("yubikey: invalid management key default flag: %w", piv.ErrMalformedPublicObject)
	}
	return metadata, nil
}

// isMetadataUnsupported reports a direct unsupported instruction or class.
func isMetadataUnsupported(err error) bool {
	status, _ := piv.CommandResponseStatus(err)
	return status == iso7816.SwInsNotSupported || status == iso7816.SwClaNotSupported
}

func (a *Adapter) observeDefaultReason(session *adapters.Session, operation, reference string, reason piv.DefaultReason) {
	if reason != piv.DefaultReasonNone {
		session.Observe(adapters.LogLevelDebug, a, operation, "%s default state unavailable, reason=%d", reference, reason)
	}
}

// ManagementKeyStatus reports unlimited management-key retries on YubiKey.
// It reads GET METADATA in the selected PIV applet without selecting an applet
// or authenticating. If the card directly rejects GET METADATA as unsupported,
// the factory state and algorithm are unknown.
func (a *Adapter) ManagementKeyStatus(session *adapters.Session) (adapters.ManagementKeyStatus, error) {
	if err := requireSessionClient(session); err != nil {
		return adapters.ManagementKeyStatus{}, err
	}
	metadata, err := readManagementKeyMetadata(session.Client, true)
	if err != nil {
		if !isMetadataUnsupported(err) {
			return adapters.ManagementKeyStatus{}, fmt.Errorf("yubikey: read management key metadata: %w", err)
		}
		metadata.DefaultReason = piv.DefaultReasonUnsupported
	}
	a.observeDefaultReason(session, "management-key-status", "management key", metadata.DefaultReason)
	return adapters.ManagementKeyStatus{
		RetriesLeft:   adapters.UnlimitedRetries,
		MaxRetries:    adapters.UnlimitedRetries,
		DefaultState:  metadata.DefaultState,
		DefaultReason: metadata.DefaultReason,
		Algorithm:     metadata.Algorithm,
	}, nil
}

func readSlotMetadata(client *piv.Client, slot piv.Slot) (yubiKeySlotMetadata, error) {
	return readSlotMetadataForStep(client, slot, operation.Step{Role: operation.Read, Slot: byte(slot)})
}

func verifySlotMetadata(client *piv.Client, slot piv.Slot, stage string) (yubiKeySlotMetadata, error) {
	return readSlotMetadataForStep(client, slot, operation.Step{Role: operation.Verify, Stage: stage, Slot: byte(slot)})
}

func readSlotMetadataForStep(client *piv.Client, slot piv.Slot, step operation.Step) (yubiKeySlotMetadata, error) {
	values, err := readMetadataForStep(client, byte(slot), false, step)
	if err != nil {
		return yubiKeySlotMetadata{}, err
	}
	algorithm := values[yubiKeyMetadataTagAlgorithm]
	policy := values[yubiKeyMetadataTagPolicy]
	publicKeyEncoded, hasPublicKey := values[yubiKeyMetadataTagPublicKey]
	if len(algorithm) != 1 || len(policy) != 2 {
		return yubiKeySlotMetadata{}, fmt.Errorf("yubikey: incomplete slot metadata: %w", piv.ErrMalformedPublicObject)
	}
	var publicKey any
	if hasPublicKey {
		if len(publicKeyEncoded) == 0 {
			return yubiKeySlotMetadata{}, fmt.Errorf("yubikey: empty slot metadata public key: %w", piv.ErrMalformedPublicObject)
		}
		publicKey, err = piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, iso7816.EncodeTLV(0x7F49, publicKeyEncoded)))
		if err != nil {
			return yubiKeySlotMetadata{}, fmt.Errorf("yubikey: parse slot public key: %w", err)
		}
		// Stored objects carry no algorithm context, so an ambiguous
		// Ed25519/X25519 raw key parses with Algorithm zero. Resolve
		// it from the metadata algorithm byte when recognized.
		if opaque, ok := publicKey.(*piv.OpaquePublicKey); ok && opaque.Algorithm == 0 {
			if algorithm[0] == piv.AlgEd25519 || algorithm[0] == piv.AlgX25519 {
				opaque.Algorithm = algorithm[0]
			}
		}
		actualAlgorithm, err := piv.PublicKeyAlgorithm(publicKey)
		if err != nil {
			return yubiKeySlotMetadata{}, fmt.Errorf("yubikey: metadata public key does not match algorithm: %w: %w", piv.ErrMalformedPublicObject, err)
		}
		if actualAlgorithm != algorithm[0] {
			return yubiKeySlotMetadata{}, fmt.Errorf("yubikey: metadata public key does not match algorithm %02X (got %02X): %w",
				algorithm[0], actualAlgorithm, piv.ErrMalformedPublicObject)
		}
	}

	return yubiKeySlotMetadata{
		Algorithm:   algorithm[0],
		PINPolicy:   policy[0],
		TouchPolicy: policy[1],
		Generated:   len(values[yubiKeyMetadataTagOrigin]) > 0 && values[yubiKeyMetadataTagOrigin][0] == yubiKeyOriginGenerated,
		PublicKey:   publicKey,
	}, nil
}

func setManagementKey(client *piv.Client, algorithm byte, key []byte, requireTouch bool) error {
	p2 := byte(yubiKeySetManagementKeyNoUI)
	if requireTouch {
		p2 = yubiKeySetManagementKeyTouch
	}
	data := append([]byte{algorithm}, iso7816.EncodeTLV(uint(piv.SlotManagement), key)...)
	cmd := &iso7816.Command{
		Cla:  0x00,
		Ins:  yubiKeyInsSetManagementKey,
		P1:   0xFF,
		P2:   p2,
		Data: data,
		Le:   -1,
	}
	resp, err := operationbridge.WithOperationStep(client, operation.Step{Role: operation.Target, Stage: "write", Slot: byte(piv.SlotManagement)}).Execute(cmd)
	if err != nil {
		return fmt.Errorf("set YubiKey management key: %w", err)
	}
	if err := resp.Err(); err != nil {
		return fmt.Errorf("set YubiKey management key: %w", err)
	}
	return nil
}
