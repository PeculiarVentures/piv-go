package yubikey

import (
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// ClassifyManagementKeyRejection interprets a direct response to the
// management-key challenge answer. Security status 6982 reports rejection
// without a retry count or a blocked state.
func (a *Adapter) ClassifyManagementKeyRejection(sw uint16, step piv.CredentialStep, err error) error {
	if sw != iso7816.SwSecurityNotSatisfied {
		return err
	}
	return &piv.CredentialRejectedError{
		Kind:        piv.CredentialManagementKey,
		Step:        step,
		RetriesLeft: -1,
		Err:         err,
	}
}
