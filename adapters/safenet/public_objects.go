package safenet

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	adapterslots "github.com/PeculiarVentures/piv-go/adapters/slots"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

func publicObjectForParsing(fusion bool, tag uint, data []byte) []byte {
	if !fusion || !isPrimaryPublicObjectTag(tag) {
		return data
	}
	return normalizeFusionRSAObject(data)
}

// normalizeFusionRSAObject handles the exact RSA layout written by Fusion's
// vendor module. Only the nested length is short. Keep the original read
// for comparisons and pass the corrected copy to the standard parsers.
func normalizeFusionRSAObject(data []byte) []byte {
	var header []byte
	switch len(data) {
	case 279:
		header = []byte{
			0x53, 0x82, 0x01, 0x13,
			0x7F, 0x49, 0x82, 0x01, 0x07,
			0x81, 0x82, 0x01, 0x00,
		}
	case 407:
		header = []byte{
			0x53, 0x82, 0x01, 0x93,
			0x7F, 0x49, 0x82, 0x01, 0x87,
			0x81, 0x82, 0x01, 0x80,
		}
	default:
		return data
	}
	// The modulus must use all 2048 or 3072 bits. Its fixed length ends
	// immediately before the 65537 exponent and the 71/FE trailer.
	if !bytes.HasPrefix(data, header) || data[len(header)]&0x80 == 0 ||
		!bytes.HasSuffix(data, []byte{0x82, 0x03, 0x01, 0x00, 0x01, 0x71, 0x01, 0x00, 0xFE, 0x00}) {
		return data
	}
	const templateLengthLowByteOffset = 8
	corrected := bytes.Clone(data)
	corrected[templateLengthLowByteOffset] += 2
	return corrected
}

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

// readPublicObject carries the evidence for a mapped Fusion slot object.
// A proven absence still returns the original status for diagnostics.
func (target fusionSlot) readPublicObject(client *piv.Client, tag uint, stage string) (data []byte, absent bool, err error) {
	if tag != target.standardTag && tag != target.mirrorTag {
		return nil, false, fmt.Errorf("public object %06X is not mapped to Fusion slot %s", tag, target.slot)
	}
	read, proof := operationbridge.WithCommandEvidence(client, operation.Step{Stage: stage, Role: operation.Read, Slot: byte(target.slot), Object: tag})
	data, err = read.GetData(tag)
	if err != nil {
		direct, ok := proof.DirectResponse()
		absent = ok && direct.Header == [4]byte{0x00, 0xCB, 0x3F, 0xFF} &&
			(isSafeNetClearAbsence(direct.Status) || direct.Status == iso7816.SwWrongData)
		return nil, absent, err
	}
	if !proof.SuccessfulResponse() {
		return nil, false, fmt.Errorf("SafeNet public object %06X response is unverified", tag)
	}
	return data, false, nil
}

func (target fusionSlot) inspectPublicObject(client *piv.Client, tag uint, stage string) ([]byte, adapters.SlotDescription, error) {
	data, absent, err := target.readPublicObject(client, tag, stage)
	switch {
	case absent:
		return nil, adapterslots.DescribeDataObject(nil, iso7816.StatusError(iso7816.SwFileNotFound)), err
	case err != nil:
		// The generic parser accepts ordinary GET DATA not-found statuses.
		// Preserve the error here when the direct response was unproven.
		d := adapters.SlotDescription{KeyAlgorithm: "-", CertLabel: "-", ManagedKeyState: adapters.SlotStateError, PublicKeyError: err}
		d.SetKeyState(adapters.SlotStateError, err)
		d.SetCertState(adapters.SlotStateError, err)
		return nil, d, err
	default:
		// The strict read has verified the response and the slot's object mapping.
		return data, adapterslots.DescribeDataObject(normalizeFusionRSAObject(data), nil), nil
	}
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
