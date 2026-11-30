package safenet

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ErrSlotResetPublicObject indicates that the standard slot object still
// supplies a certificate or a legacy public template.
var ErrSlotResetPublicObject = errors.New("standard slot object contains a certificate or public key template")

// ResetSlot clears the SafeNet mirror before changing private slot state.
// It requires the standard object to have no certificate or public template.
func (a *Adapter) ResetSlot(session *adapters.Session, slot piv.Slot) error {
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
	return session.WithTransaction(func(scoped *adapters.Session) error {
		scoped.Observe(adapters.LogLevelInfo, a, "reset-slot", "starting SafeNet slot reset for %s", slot)
		data, readErr := readPublicObject(scoped.Client, standardTag)
		standard := adapterslots.DescribeDataObject(data, readErr)
		if standard.PublicKeyError != nil {
			return fmt.Errorf("inspect standard public object for slot %s: %w", slot, standard.PublicKeyError)
		}
		if standard.CertState == adapters.SlotStatePresent || standard.PublicKey != nil {
			return fmt.Errorf("reset SafeNet slot %s: %w", slot, ErrSlotResetPublicObject)
		}
		if err := scoped.AuthenticateManagementKey(a); err != nil {
			return fmt.Errorf("authenticate management key: %w", err)
		}
		if err := selectAdminApplet(scoped.Client); err != nil {
			return err
		}
		if err := readVersion(scoped.Client); err != nil {
			return err
		}
		scoped.Observe(adapters.LogLevelDebug, a, "reset-slot", "clearing SafeNet objects for slot %s", slot)
		return clearManagedVendorSlot(scoped.Client, slot, vendorTag, mirrorTag, "reset slot", false)
	})
}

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

// ResetToken clears SafeNet vendor objects and restores the default
// management key so the token can be reinitialized with factory credentials.
func (a *Adapter) ResetToken(session *adapters.Session, params adapters.ResetTokenParams) error {
	if params.PUK == "" {
		return fmt.Errorf("safenet: PUK is required for token reset")
	}
	if len(params.PUK) > 8 {
		return fmt.Errorf("safenet: PUK must be 8 bytes or fewer")
	}
	session.Observe(adapters.LogLevelInfo, a, "reset-token", "starting SafeNet token reset")
	if err := session.AuthenticateManagementKey(a); err != nil {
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

	for _, object := range piv.KnownObjects() {
		session.Observe(adapters.LogLevelDebug, a, "reset-token", "clearing PIV data object %06X", object.Tag)
		if err := clearSafeNetObject(session.Client, object.Tag, iso7816.EncodeTLV(0x53, nil)); err != nil {
			return fmt.Errorf("reset PIV data object %X: %w", object.Tag, err)
		}
	}

	if err := readResetCredentialMetadata(session.Client); err != nil {
		return err
	}

	session.Observe(adapters.LogLevelDebug, a, "reset-token", "restoring default PIN")
	if err := session.Client.UnblockPIN(params.PUK, defaultPIN); err != nil {
		return fmt.Errorf("restore default PIN with provided PUK: %w", err)
	}

	session.Observe(adapters.LogLevelDebug, a, "reset-token", "restoring default PUK")
	if err := session.Client.ChangePUK(params.PUK, defaultPUK); err != nil {
		return fmt.Errorf("restore default PUK: %w", err)
	}

	session.Observe(adapters.LogLevelDebug, a, "reset-token", "restoring default management key")
	if err := a.ChangeManagementKey(session, defaultManagementAlgorithm, defaultManagementKey); err != nil {
		return fmt.Errorf("restore default management key: %w", err)
	}

	session.Observe(adapters.LogLevelInfo, a, "reset-token", "completed SafeNet token reset")
	return nil
}
