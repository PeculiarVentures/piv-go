package safenet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/PeculiarVentures/piv-go/adapters"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrManagementKeyRotationRequiresAES128 reports that SafeNet accepts only
// AES-128 as the new management key algorithm.
var ErrManagementKeyRotationRequiresAES128 = fmt.Errorf("%w: SafeNet requires AES-128 for the new key", adapters.ErrManagementKeyChangeUnsupported)

// ValidateManagementKeyChange checks the SafeNet policy for the new key.
func (a *Adapter) ValidateManagementKeyChange(_ context.Context, _ *adapters.Session, algorithm byte, key []byte) error {
	return validateManagementKeyChange(algorithm, key)
}

func validateManagementKeyChange(algorithm byte, key []byte) error {
	if err := piv.ValidateManagementKey(algorithm, key); err != nil {
		return fmt.Errorf("new management key: %w", err)
	}
	if algorithm != piv.AlgAES128 {
		return ErrManagementKeyRotationRequiresAES128
	}
	return nil
}

// ChangeManagementKey selects the SafeNet admin applet on logical channel 1,
// authenticates the current key, writes FF840B, and authenticates the new key.
// The caller's session receives the verified key even if transaction cleanup fails.
// An error before verification may leave the key on the card uncertain.
func (a *Adapter) ChangeManagementKey(session *adapters.Session, newAlgorithm byte, newKey []byte) (err error) {
	tracker := operation.New(piv.OperationChangeManagementKey)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()

	if err := validateManagementKeyChange(newAlgorithm, newKey); err != nil {
		return err
	}
	if err := requireSessionClient(session); err != nil {
		return err
	}
	if err := session.ValidateManagementCredentials(); err != nil {
		return fmt.Errorf("current management key: %w", err)
	}
	err = withCurrentSelection(session, tracker, func(scoped *adapters.Session) error {
		if err := a.changeManagementKey(scoped, newAlgorithm, newKey); err != nil {
			return err
		}
		session.ManagementAlgorithm = newAlgorithm
		session.ManagementKey = append([]byte(nil), newKey...)
		tracker.Confirm()
		return nil
	})
	if end, ok := err.(*piv.TransactionEndError); ok && end.CallbackSucceeded {
		tracker.SetStage("end")
		return &adapters.ManagementKeyMutationError{Stage: "transaction cleanup", Verified: true, Err: err}
	}
	return err
}

func (a *Adapter) changeManagementKey(session *adapters.Session, newAlgorithm byte, newKey []byte) error {
	if err := selectAdminApplet(session.Client); err != nil {
		return err
	}
	if err := readVersion(session.Client); err != nil {
		return err
	}
	if err := readManagementMetadata(session.Client); err != nil {
		return err
	}
	// Current-key inference updates its session. Publish new credentials to
	// the caller's session only after the write has been verified.
	current := session.Clone()
	current.Client = operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "authentication", Role: operation.Present})
	if err := current.AuthenticateManagementKey(a); err != nil {
		return fmt.Errorf("authenticate current management key: %w", err)
	}
	write := operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "write", Role: operation.Target, Object: 0xFF840B})
	if err := write.PutData(0xFF840B, buildManagementKeyObject(newAlgorithm, newKey)); err != nil {
		cause := fmt.Errorf("store SafeNet management key object: %w", err)
		if internalutil.CardWriteMayHaveChanged(err) {
			return &adapters.ManagementKeyMutationError{Stage: "write", Err: cause}
		}
		return cause
	}
	verify := operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "verification", Role: operation.Verify})
	if err := verify.AuthenticateManagementKeyWithAlgorithm(newAlgorithm, newKey); err != nil {
		return &adapters.ManagementKeyMutationError{Stage: "verification", Err: err}
	}
	return nil
}

// ManagementKeyStatus selects PIV on channel 0 and reads the SafeNet management
// key retry counter from the proprietary admin object on channel 1. Reselecting
// PIV may clear existing PIV authentication. A direct 6881 triggers selection
// of the admin applet on channel 1 and a retry. These selections can persist
// if a subsequent read fails. The method supplies no factory or algorithm observation.
func (a *Adapter) ManagementKeyStatus(session *adapters.Session) (adapters.ManagementKeyStatus, error) {
	if err := session.Client.Select(); err != nil {
		return adapters.ManagementKeyStatus{}, fmt.Errorf("safenet: select PIV application: %w", err)
	}
	data, _, err := getCredentialMetadata(session.Client, 0xFF840B)
	if err != nil {
		return adapters.ManagementKeyStatus{}, fmt.Errorf("safenet: read management key status: %w", err)
	}
	status, err := parseSafeNetManagementKeyStatus(data)
	if err != nil {
		return adapters.ManagementKeyStatus{}, fmt.Errorf("safenet: parse management key status: %w", err)
	}
	return status, nil
}

func selectAdminApplet(client *piv.Client) error {
	client = operationbridge.WithOperationStep(client, operation.Step{Stage: "select-admin", Role: operation.Select})
	resp, err := client.Execute(&iso7816.Command{Cla: 0x01, Ins: 0xA4, P1: 0x04, P2: 0x00, Data: adminAID, Le: -1})
	if err != nil {
		return fmt.Errorf("select SafeNet admin applet: %w", err)
	}
	if err := resp.Err(); err != nil {
		return fmt.Errorf("select SafeNet admin applet: %w", err)
	}
	return nil
}

func readVersion(client *piv.Client) error {
	client = operationbridge.WithOperationStep(client, operation.Step{Stage: "read-version", Role: operation.Read})
	resp, err := client.Execute(adminVersionCommand())
	if err != nil {
		return fmt.Errorf("read SafeNet version: %w", err)
	}
	if err := resp.Err(); err != nil {
		return fmt.Errorf("read SafeNet version: %w", err)
	}
	return nil
}

func adminVersionCommand() *iso7816.Command {
	return &iso7816.Command{Cla: 0x81, Ins: 0xCB, P1: 0xDF, P2: 0x30, Le: 0x08}
}

func readMetadata(client *piv.Client, slot piv.Slot) error {
	tag, err := generationObjectTag(slot)
	if err != nil {
		return err
	}
	return readMetadataTag(client, tag)
}

func readManagementMetadata(client *piv.Client) error {
	for _, tag := range []uint{0xFF8180, 0xFF840B} {
		if err := readMetadataTag(client, tag); err != nil {
			return err
		}
	}
	return nil
}

func readResetCredentialMetadata(client *piv.Client) error {
	for _, tag := range []uint{0xFF8180, 0xFF8181} {
		if err := readMetadataTag(client, tag); err != nil {
			return err
		}
	}
	return nil
}

func readMetadataTag(client *piv.Client, tag uint) error {
	client = operationbridge.WithOperationStep(client, operation.Step{Stage: "read-metadata", Role: operation.Read, Object: tag})
	_, err := client.ExecuteChecked(&iso7816.Command{Cla: 0x81, Ins: 0xCB, P1: 0x3F, P2: 0xFF, Data: iso7816.EncodeTLV(0x4D, iso7816.EncodeTag(tag)), Le: 256})
	if status, _ := piv.CommandResponseStatus(err); err == nil || status == iso7816.SwFileNotFound {
		return nil
	}
	return fmt.Errorf("read SafeNet metadata for tag %X: %w", tag, err)
}

// allowWrongDataAsAbsence extends the standard SafeNet public-object rules
// to a Fusion object qualified by the caller.
func clearSafeNetObject(client *piv.Client, step operation.Step, value []byte, allowWrongDataAsAbsence bool) error {
	step.Role = operation.Target
	write, proof := operationbridge.WithCommandEvidence(client, step)
	writeErr := write.PutData(step.Object, value)
	if writeErr == nil {
		return nil
	}
	return verifyRejectedSafeNetClear(write, proof, value, allowWrongDataAsAbsence, writeErr)
}

func verifyRejectedSafeNetClear(write *piv.Client, proof *operation.Command, value []byte, allowWrongDataAsAbsence bool, writeErr error) error {
	// A missing-object reply or wrong data can prompt a readback when
	// GET DATA reads the entire object. A generation object contains private material
	// that this read cannot establish as absent.
	rejected, direct := proof.DirectResponse()
	if !direct || rejected.Header != [4]byte{0x00, 0xDB, 0x3F, 0xFF} ||
		(rejected.Status != iso7816.SwWrongData && !isSafeNetClearAbsence(rejected.Status)) ||
		!bytes.Equal(value, []byte{0x53, 0x00}) {
		return writeErr
	}
	tag := rejected.Step.Object
	empty, readErr := verifySafeNetObjectCleared(write, tag, value, allowWrongDataAsAbsence)
	if empty {
		operationbridge.ConfirmOperationFallback(write, func(e operation.CommandEvidence) bool {
			return e == rejected
		})
		return nil
	}
	if readErr != nil {
		return errors.Join(writeErr, fmt.Errorf("verify cleared object %X: %w", tag, readErr))
	}
	return fmt.Errorf("verify cleared object %X: object is not empty: %w", tag, writeErr)
}

func verifySafeNetObjectCleared(client *piv.Client, tag uint, emptyValue []byte, allowWrongDataAsAbsence bool) (bool, error) {
	read := func(tag uint, allowWrongData bool) (empty, wrongData bool, err error) {
		scoped, proof := operationbridge.WithCommandEvidence(client, operation.Step{
			Stage: "verify cleared object", Role: operation.Verify, Object: tag,
		})
		data, err := scoped.GetData(tag)
		if err == nil {
			if !proof.SuccessfulResponse() {
				return false, false, errors.New("GET DATA response is unproven")
			}
			return bytes.Equal(data, emptyValue), false, nil
		}
		if direct, ok := proof.DirectResponse(); ok && direct.Header == [4]byte{0x00, 0xCB, 0x3F, 0xFF} {
			wrongData = direct.Status == iso7816.SwWrongData
			empty = isSafeNetClearAbsence(direct.Status) || wrongData && (allowWrongData || safeNetAllowsWrongDataAsAbsence(tag))
			if empty {
				return true, wrongData, nil
			}
		}
		return empty, wrongData, err
	}
	empty, wrongData, err := read(tag, allowWrongDataAsAbsence)
	if tag != piv.ObjectCHUID || (!empty && !wrongData) {
		return empty, err
	}
	// The alias can still expose a CHUID after the standard object is
	// gone. Check it on the same selection used for the failed clear.
	aliasEmpty, _, aliasErr := read(safeNetCHUIDAlias, false)
	if !aliasEmpty {
		return false, errors.Join(err, aliasErr)
	}
	return true, nil
}

func isSafeNetClearAbsence(status uint16) bool {
	return status == iso7816.SwFileNotFound || status == iso7816.SwReferencedDataNotFound
}

// getCredentialMetadata reports a direct metadata status only if the
// transaction reached the read and finished without an End error.
func getCredentialMetadata(client *piv.Client, tag uint) ([]byte, uint16, error) {
	var data []byte
	var status uint16
	// Keep the selection and retry together so another PC/SC client cannot change the applet between them.
	err := client.WithTransaction(context.Background(), func(scoped *piv.Client) error {
		var err error
		data, err = getMetadata(scoped, tag)
		if sw, ok := piv.CommandResponseStatus(err); ok && sw == iso7816.SwLogicalChannelNotSupported {
			if err := selectAdminApplet(scoped); err != nil {
				return err
			}
			data, err = getMetadata(scoped, tag)
		}
		status, _ = piv.CommandResponseStatus(err)
		return err
	})
	var end *piv.TransactionEndError
	if errors.As(err, &end) {
		status = 0
	}
	return data, status, err
}

func getMetadata(client *piv.Client, tag uint) ([]byte, error) {
	cmd := &iso7816.Command{
		Cla:  0x81,
		Ins:  0xCB,
		P1:   0x3F,
		P2:   0xFF,
		Data: iso7816.EncodeTLV(0x4D, iso7816.EncodeTag(tag)),
		Le:   256,
	}
	resp, err := client.ExecuteChecked(cmd)
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

func parseSafeNetManagementKeyStatus(data []byte) (adapters.ManagementKeyStatus, error) {
	// Keep accepting unsigned big-endian counts that fit the public int fields.
	maximum, remaining, err := parseCredentialRetryCounts(data, 8)
	if err != nil {
		return adapters.ManagementKeyStatus{}, err
	}
	return adapters.ManagementKeyStatus{MaxRetries: maximum, RetriesLeft: remaining, Blocked: remaining == 0}, nil
}

func parseCredentialRetryCounts(data []byte, maxCounterBytes int) (maximum, remaining int, err error) {
	counters, err := parseCredentialRetryFields(data)
	if err != nil {
		return 0, 0, err
	}
	maximum, err = readCredentialRetryCount(counters[0x9A], maxCounterBytes)
	if err != nil {
		return 0, 0, err
	}
	remaining, err = readCredentialRetryCount(counters[0x9B], maxCounterBytes)
	if err != nil {
		return 0, 0, err
	}
	if maximum != adapters.UnknownRetries && remaining > maximum {
		return 0, 0, fmt.Errorf("safenet: remaining retries %d exceed configured maximum %d", remaining, maximum)
	}
	return maximum, remaining, nil
}

func readCredentialRetryCount(counter *iso7816.TLV, maxBytes int) (int, error) {
	if counter == nil {
		return adapters.UnknownRetries, nil
	}
	value := counter.Value
	if maxBytes == 1 && len(value) != 1 {
		return 0, fmt.Errorf("safenet: credential retry counter %X has length %d, want 1", counter.Tag, len(value))
	}
	if len(value) == 0 || len(value) > maxBytes {
		return 0, fmt.Errorf("safenet: credential retry counter %X has length %d, want 1 to %d", counter.Tag, len(value), maxBytes)
	}
	var count uint64
	for _, b := range value {
		count = count<<8 | uint64(b)
	}
	if count > math.MaxInt {
		return 0, fmt.Errorf("safenet: credential retry counter %X exceeds the range of int", counter.Tag)
	}
	return int(count), nil
}

func parseCredentialRetryFields(data []byte) (map[uint]*iso7816.TLV, error) {
	tlvs, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, err
	}
	// Counters can appear at the top level, inside E2, or in its A0 and A1
	// templates. Other fields can hold opaque bytes.
	fields := tlvs
	for _, tlv := range tlvs {
		if tlv.Tag != 0xE2 {
			continue
		}
		inner, err := iso7816.ParseAllTLV(tlv.Value)
		if err != nil {
			return nil, err
		}
		fields = append(fields, inner...)
		for _, template := range inner {
			if template.Tag != 0xA0 && template.Tag != 0xA1 {
				continue
			}
			contents, err := iso7816.ParseAllTLV(template.Value)
			if err != nil {
				return nil, err
			}
			fields = append(fields, contents...)
		}
	}

	counters := make(map[uint]*iso7816.TLV, 2)
	for _, field := range fields {
		if field.Tag != 0x9A && field.Tag != 0x9B {
			continue
		}
		if counters[field.Tag] != nil {
			return nil, fmt.Errorf("safenet: duplicate credential retry counter %X", field.Tag)
		}
		counters[field.Tag] = field
	}
	return counters, nil
}

func buildManagementKeyObject(algorithm byte, key []byte) []byte {
	inner := iso7816.EncodeTLV(0x80, []byte{algorithm})
	inner = append(inner, iso7816.EncodeTLV(0x90, key)...)
	return iso7816.EncodeTLV(0x7F4A, inner)
}
