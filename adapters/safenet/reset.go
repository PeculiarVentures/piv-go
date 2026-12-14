package safenet

import (
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// DescribeReset reports the SafeNet reset policy requirements.
func (a *Adapter) DescribeReset(session *adapters.Session) (adapters.ResetRequirements, error) {
	if err := requireSession(session); err != nil {
		return adapters.ResetRequirements{}, err
	}
	return adapters.ResetRequirements{
		RequiresPUK: true,
		Fields: []adapters.InitializationField{{
			Name:        "puk",
			Label:       "PUK",
			Description: "Current PUK used to restore the factory PIN and PUK during reset",
			Secret:      true,
			Required:    true,
		}},
	}, nil
}

// ResetDefaults returns the factory credentials restored by SafeNet token reset.
func (a *Adapter) ResetDefaults() adapters.ResetDefaults {
	return adapters.ResetDefaults{
		PIN:                 defaultPIN,
		PUK:                 defaultPUK,
		ManagementAlgorithm: defaultManagementAlgorithm,
		ManagementKey:       append([]byte(nil), defaultManagementKey...),
	}
}

// ResetToken clears SafeNet vendor and PIV objects, restores the default PIN
// and PUK, and verifies the restored management key before updating the session.
// It selects the admin applet on channel 1 and reselects PIV on channel 0 during
// enumeration. An interruption may leave some of the changes in effect.
func (a *Adapter) ResetToken(session *adapters.Session, params adapters.ResetTokenParams) (err error) {
	tracker := operation.New(piv.OperationReset)
	defer func() { err = operationbridge.FinishOperation(tracker, err) }()

	if params.PUK == "" {
		return fmt.Errorf("safenet: PUK is required for token reset")
	}
	if len(params.PUK) > 8 {
		return fmt.Errorf("safenet: PUK must be 8 bytes or fewer")
	}
	if session == nil || session.Client == nil {
		// Retain the authentication error for an absent session or client.
		return fmt.Errorf("authenticate management key: %w", session.AuthenticateManagementKey(a))
	}
	return withCurrentSelection(session, tracker, func(scoped *adapters.Session) error {
		if err := a.resetToken(scoped, params); err != nil {
			return err
		}
		session.ManagementAlgorithm = defaultManagementAlgorithm
		session.ManagementKey = append([]byte(nil), defaultManagementKey...)
		tracker.Confirm()
		return nil
	})
}

func (a *Adapter) resetToken(session *adapters.Session, params adapters.ResetTokenParams) error {
	session.Observe(adapters.LogLevelInfo, a, "reset-token", "starting SafeNet token reset")
	if err := authenticateForMutation(session, a); err != nil {
		return fmt.Errorf("authenticate management key: %w", err)
	}
	if err := selectAdminApplet(session.Client); err != nil {
		return err
	}
	if err := readVersion(session.Client); err != nil {
		return err
	}

	structure, err := a.determineTokenStructure(session)
	if err != nil {
		return err
	}

	session.Observe(adapters.LogLevelDebug, a, "reset-token", "clearing vendor containers")
	if err := a.clearContainers(session, structure, nil); err != nil {
		return err
	}

	fusion := isFusionReader(session.ReaderName)
	for _, object := range piv.KnownObjects() {
		session.Observe(adapters.LogLevelDebug, a, "reset-token", "clearing PIV data object %06X", object.Tag)
		step := operation.Step{Stage: "clear PIV data object", Object: object.Tag}
		if err := clearSafeNetObject(session.Client, step, iso7816.EncodeTLV(0x53, nil), fusion && object.Tag == piv.ObjectCCC); err != nil {
			return fmt.Errorf("reset PIV data object %X: %w", object.Tag, err)
		}
	}

	if err := readResetCredentialMetadata(session.Client); err != nil {
		return err
	}

	session.Observe(adapters.LogLevelDebug, a, "reset-token", "restoring default PIN")
	unblock := operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "restore default PIN", Role: operation.Target})
	if err := unblock.UnblockPIN(params.PUK, defaultPIN); err != nil {
		return fmt.Errorf("restore default PIN with provided PUK: %w", err)
	}

	session.Observe(adapters.LogLevelDebug, a, "reset-token", "restoring default PUK")
	change := operationbridge.WithOperationStep(session.Client, operation.Step{Stage: "restore default PUK", Role: operation.Target})
	if err := change.ChangePUK(params.PUK, defaultPUK); err != nil {
		return fmt.Errorf("restore default PUK: %w", err)
	}

	session.Observe(adapters.LogLevelDebug, a, "reset-token", "restoring default management key")
	if err := a.changeManagementKey(session, defaultManagementAlgorithm, defaultManagementKey); err != nil {
		return fmt.Errorf("restore default management key: %w", err)
	}

	session.Observe(adapters.LogLevelInfo, a, "reset-token", "completed SafeNet token reset")
	return nil
}
