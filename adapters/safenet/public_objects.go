package safenet

import (
	"crypto"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func readPublicObject(client *piv.Client, tag uint) ([]byte, error) {
	data, err := client.GetData(tag)
	// SafeNet uses 6A80 for these missing public objects, without proving private-key absence.
	if safeNetAllowsWrongDataAsAbsence(tag) && iso7816.IsStatus(err, iso7816.SwWrongData) {
		return nil, fmt.Errorf("safenet: public object %X not found: %w", tag, iso7816.StatusError(iso7816.SwFileNotFound))
	}
	return data, err
}

func parsePublicObjectCertificate(data []byte) ([]byte, error) {
	certificate, err := piv.ParseCertificateObjectDER(data)
	if err == nil {
		if len(certificate) == 0 {
			return nil, fmt.Errorf("safenet: empty certificate payload: %w", piv.ErrMalformedPublicObject)
		}
		return certificate, nil
	}
	description := adapterslots.DescribeDataObject(data, nil)
	if description.CertState == adapters.SlotStateAbsent && description.PublicKeyError == nil {
		return nil, iso7816.StatusError(iso7816.SwFileNotFound)
	}
	if description.PublicKeyError != nil {
		return nil, description.PublicKeyError
	}
	return nil, errors.Join(piv.ErrMalformedPublicObject, err)
}

func parsePublicObjectStoredKey(data []byte) (crypto.PublicKey, error) {
	key, err := piv.ParsePublicKeyObject(data)
	if err == nil {
		return key, nil
	}
	description := adapterslots.DescribeDataObject(data, nil)
	if description.KeyError != nil {
		return nil, description.KeyError
	}
	if description.CertError != nil {
		return nil, description.CertError
	}
	return nil, iso7816.StatusError(iso7816.SwFileNotFound)
}
