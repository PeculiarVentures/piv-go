package yubikey

import (
	"bytes"
	"context"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// PINStatus reads retry counters and the factory flag with one GET METADATA in
// the selected PIV applet. It neither selects an applet nor presents a secret.
// If the card directly rejects GET METADATA as unsupported, an empty VERIFY
// reads the reference status. For PUK, a direct VERIFY status of 6A80 or 6A88
// reports unknown retries.
//
// DefaultState reflects the value reported by the card in tag 05, where a
// single byte 00 means changed and 01 means factory. Using the PIN flag for
// automatic credential entry or policy requires a known ordinary YubiKey
// model on the current connection. The reliability of either PIN flag value
// is unverified for Bio and unidentified devices. PINStatus performs no
// model detection. The PUK observation uses its own metadata response.
func (a *Adapter) PINStatus(session *adapters.Session, pinType piv.PINType) (adapters.PINStatus, error) {
	if err := requireSessionClient(session); err != nil {
		return adapters.PINStatus{}, err
	}

	session.Observe(adapters.LogLevelDebug, a, "read-pin-status", "reading YubiKey PIN metadata for %v", pinType)
	metadata, metadataErr := readPINMetadata(session.Client, pinType, true)
	reference := fmt.Sprintf("PIN reference 0x%02X", byte(pinType))
	if metadataErr == nil {
		session.Observe(adapters.LogLevelDebug, a, "read-pin-status", "using YubiKey PIN metadata for %v", pinType)
		a.observeDefaultReason(session, "read-pin-status", reference, metadata.DefaultReason)
		return adapters.PINStatus{
			Type:          pinType,
			RetriesLeft:   metadata.AttemptsRemaining,
			MaxRetries:    metadata.TotalAttempts,
			Blocked:       metadata.AttemptsRemaining == 0,
			DefaultState:  metadata.DefaultState,
			DefaultReason: metadata.DefaultReason,
		}, nil
	}
	if !isMetadataUnsupported(metadataErr) {
		return adapters.PINStatus{}, fmt.Errorf("yubikey: read PIN metadata: %w", metadataErr)
	}

	session.Observe(adapters.LogLevelDebug, a, "read-pin-status", "falling back to standard PIV PIN status for %v", pinType)
	status, err := session.Client.PINStatus(pinType)
	if err != nil && pinType == piv.PINTypePUK {
		if sw, direct := piv.CommandResponseStatus(err); direct && (sw == iso7816.SwReferencedDataNotFound || sw == iso7816.SwWrongData) {
			session.Observe(adapters.LogLevelInfo, a, "read-pin-status", "PUK metadata unavailable, reporting unknown retry count")
			// The standard read already initialized both counters as unknown.
			err = nil
		}
	}
	if err == nil {
		status.DefaultReason = piv.DefaultReasonUnsupported
		a.observeDefaultReason(session, "read-pin-status", reference, status.DefaultReason)
	}
	return status, err
}

// ChangePIN changes the PIN using the standard PIV command. A qualifying
// direct 63C2 refusal can trigger a read-only GET VERSION on the selected PIV
// applet in the same transaction. No extra command is sent on success.
func (a *Adapter) ChangePIN(session *adapters.Session, oldPIN string, newPIN string) error {
	return changeCredential(session, piv.OperationChangePIN, oldPIN, newPIN, [4]byte{0, 0x24, 0, 0x80}, func(client *piv.Client) error {
		return client.ChangePIN(oldPIN, newPIN)
	})
}

// ChangePUK changes the PUK using the standard PIV command. It uses the same
// read-only refusal qualification as ChangePIN.
func (a *Adapter) ChangePUK(session *adapters.Session, oldPUK string, newPUK string) error {
	return changeCredential(session, piv.OperationChangePUK, oldPUK, newPUK, [4]byte{0, 0x24, 0, 0x81}, func(client *piv.Client) error {
		return client.ChangePUK(oldPUK, newPUK)
	})
}

// UnblockPIN resets the PIN retry counter and changes the PIN using the PUK.
// It uses the same read-only refusal qualification as ChangePIN.
func (a *Adapter) UnblockPIN(session *adapters.Session, puk string, newPIN string) error {
	return changeCredential(session, piv.OperationUnblockPIN, puk, newPIN, [4]byte{0, 0x2C, 0, 0x80}, func(client *piv.Client) error {
		return client.UnblockPIN(puk, newPIN)
	})
}

func changeCredential(session *adapters.Session, id, currentValue, newValue string, header [4]byte, change func(*piv.Client) error) (err error) {
	tracker := operation.New(id)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()
	if err := requireSessionClient(session); err != nil {
		return err
	}
	client := operationbridge.WithOperation(session.Client, tracker)
	// Leave parameter errors to the standard PIV method, without beginning
	// a transaction for an input that its command builder will reject.
	if len(currentValue) == 0 || len(currentValue) > 8 || len(newValue) == 0 || len(newValue) > 8 {
		return change(client)
	}
	tracker.SetStage("begin")
	return client.WithTransaction(context.Background(), func(scoped *piv.Client) error {
		err := change(scoped)
		if err == nil {
			tracker.Confirm()
			return nil
		}
		if child, ok := err.(*piv.OperationError); ok {
			tracker.SetStage(child.Stage)
		}
		qualifyDirectPINRefusal(scoped, tracker, header)
		return err
	})
}

func qualifyDirectPINRefusal(client *piv.Client, tracker *operation.Tracker, header [4]byte) {
	// Physically checked on ordinary YubiKey 4 firmware/PIV 4.2.8 on
	// USB CCID, channel 0, without Secure Messaging. Only these exact
	// commands and direct 63C2 responses were checked against the old
	// credential and target state. The retry counter may have changed.
	tracker.QualifyRefusal(func(e operation.CommandEvidence) bool {
		return e.Header == header && e.Step.Stage == "write" && e.Status == 0x63C2
	})
	if tracker.Result().Outcome == operation.Refused {
		secure, err := client.SecureMessagingActive()
		if err == nil && !secure {
			// Read the version after the refusal inside the same reservation.
			// Direct FD data identifies the applet without clearing authentication.
			probe := operationbridge.WithOperationStep(client, operation.Step{Role: operation.Read})
			resp, err := probe.ExecuteSingle(&iso7816.Command{Ins: yubiKeyInsGetVersion, Le: -1})
			if err == nil && resp.IsSuccess() && bytes.Equal(resp.Data, []byte{4, 2, 8}) {
				return
			}
		}
	}
	tracker.QualifyRefusal(nil)
}

func readPINMetadata(client *piv.Client, pinType piv.PINType, recoverDefaultFlag bool) (yubiKeyPINMetadata, error) {
	values, err := readMetadataValues(client, byte(pinType), recoverDefaultFlag)
	if err != nil {
		return yubiKeyPINMetadata{}, err
	}
	retries, ok := values[yubiKeyMetadataTagRetries]
	if !ok {
		return yubiKeyPINMetadata{}, fmt.Errorf("yubikey: retry metadata is missing: %w", piv.ErrMalformedPublicObject)
	}
	// GET METADATA tag 06 encodes the configured and remaining counts as
	// one byte each, in that order.
	if len(retries) != 2 {
		return yubiKeyPINMetadata{}, fmt.Errorf("yubikey: retry metadata has length %d, want 2: %w", len(retries), piv.ErrMalformedPublicObject)
	}
	if retries[1] > retries[0] {
		return yubiKeyPINMetadata{}, fmt.Errorf("yubikey: remaining retries %d exceed configured maximum %d: %w", retries[1], retries[0], piv.ErrMalformedPublicObject)
	}
	defaultState, defaultReason := decodeDefaultFlag(values)
	return yubiKeyPINMetadata{
		DefaultState:      defaultState,
		DefaultReason:     defaultReason,
		TotalAttempts:     int(retries[0]),
		AttemptsRemaining: int(retries[1]),
	}, nil
}
