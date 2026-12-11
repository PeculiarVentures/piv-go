package safenet

import (
	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// PINStatus reads PIN/PUK retry status from the SafeNet credential metadata
// objects FF8180/FF8181. Tag 9A is the configured limit and 9B is the remaining count.
// A direct 6881 triggers selection of the admin applet on logical channel 1
// and a retry. A direct 6A82, 6A88, 6D00 or 6E00, or metadata that omits the
// remaining count, falls back to empty VERIFY on PIV channel 0. The method
// presents no credential and supplies no factory observation.
func (a *Adapter) PINStatus(session *adapters.Session, pinType piv.PINType) (adapters.PINStatus, error) {
	if err := requireSessionClient(session); err != nil {
		return adapters.PINStatus{}, err
	}

	status, ok, err := a.safeNetPINStatus(session, pinType)
	if err != nil || ok {
		return status, err
	}
	return session.Client.PINStatus(pinType)
}

func (a *Adapter) safeNetPINStatus(session *adapters.Session, pinType piv.PINType) (adapters.PINStatus, bool, error) {
	if err := requireSessionClient(session); err != nil {
		return adapters.PINStatus{}, false, err
	}

	var tag uint
	switch pinType {
	case piv.PINTypeCard:
		tag = 0xFF8180
	case piv.PINTypePUK:
		tag = 0xFF8181
	default:
		return adapters.PINStatus{}, false, nil
	}
	data, sw, err := getCredentialMetadata(session.Client, tag)
	if err != nil {
		switch sw {
		case iso7816.SwFileNotFound, iso7816.SwReferencedDataNotFound, iso7816.SwInsNotSupported, iso7816.SwClaNotSupported:
			return adapters.PINStatus{}, false, nil
		}
		return adapters.PINStatus{}, false, err
	}

	maximum, retries, err := parseCredentialRetryCounts(data, 1)
	if err != nil {
		return adapters.PINStatus{}, false, err
	}
	if retries == adapters.UnknownRetries {
		return adapters.PINStatus{}, false, nil
	}
	return adapters.PINStatus{Type: pinType, RetriesLeft: retries, MaxRetries: maximum, Blocked: retries == 0}, true, nil
}

// ChangePIN uses the standard CHANGE REFERENCE DATA command on SafeNet tokens.
func (a *Adapter) ChangePIN(session *adapters.Session, oldPIN string, newPIN string) error {
	return session.Client.ChangePIN(oldPIN, newPIN)
}

// ChangePUK uses the standard CHANGE REFERENCE DATA command on SafeNet tokens.
func (a *Adapter) ChangePUK(session *adapters.Session, oldPUK string, newPUK string) error {
	return session.Client.ChangePUK(oldPUK, newPUK)
}

// UnblockPIN uses the standard RESET RETRY COUNTER command on SafeNet tokens.
func (a *Adapter) UnblockPIN(session *adapters.Session, puk string, newPIN string) error {
	return session.Client.UnblockPIN(puk, newPIN)
}
