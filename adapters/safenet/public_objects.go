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
	status, _ := piv.CommandResponseStatus(err)
	if !safeNetAllowsWrongDataAsAbsence(tag) || status != iso7816.SwWrongData {
		return data, err
	}
	notFound := fmt.Errorf("safenet: public object %X not found: %w", tag, iso7816.StatusError(iso7816.SwFileNotFound))
	if tag == safeNetCHUIDAlias {
		return nil, missingCHUIDAliasError{notFound}
	}
	return nil, missingPublicObjectError{notFound}
}

// Advertise the qualified absence status to the shared slot reader.
type missingPublicObjectError struct{ error }

func (e missingPublicObjectError) Unwrap() error      { return e.error }
func (e missingPublicObjectError) StatusWord() uint16 { return iso7816.SwFileNotFound }

// A status from the original GET DATA can establish absence. A GET RESPONSE
// or transport error with the same status cannot verify the object state.
func directlyAbsentPublicObject(tag uint, err error) bool {
	status, direct := piv.CommandResponseStatus(err)
	if !direct {
		return false
	}
	switch status {
	case iso7816.SwFileNotFound, iso7816.SwReferencedDataNotFound:
		return true
	case iso7816.SwWrongData:
		return safeNetAllowsWrongDataAsAbsence(tag)
	default:
		return false
	}
}

func describePublicObjectForProof(tag uint, data []byte, err error) adapters.SlotDescription {
	if directlyAbsentPublicObject(tag, err) {
		err = iso7816.StatusError(iso7816.SwFileNotFound)
	}
	return adapterslots.DescribeDataObject(data, err)
}

type missingCHUIDAliasError struct{ error }

func (e missingCHUIDAliasError) Unwrap() error { return e.error }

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
