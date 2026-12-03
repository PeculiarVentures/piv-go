package yubikey

import (
	"crypto"
	"errors"
	"fmt"
	"strings"

	"github.com/PeculiarVentures/piv-go/adapters"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// PublicKeyObjectID is a piv-go convention in Yubico's documented undefined
// object namespace (5FFF82..5FFF95 and 5FFF9A..5FFF9E). It is not a NIST object
// assignment. Only marked piv-go records can be replaced.
func PublicKeyObjectID(slot piv.Slot) (uint, error) {
	if _, err := piv.ObjectIDForSlot(slot); err != nil {
		return 0, err
	}
	return 0x5FFF00 | uint(slot), nil
}

func mutationError(slot piv.Slot, operation, stage string, keyChanged bool, err error) error {
	return &adapters.SlotMutationError{
		Slot:                      slot,
		Operation:                 operation,
		Stage:                     stage,
		CertificateWriteAttempted: stage == adapters.StageWriteCertificate,
		PrivateKeyMayHaveChanged:  keyChanged,
		Err:                       err,
	}
}

func publicWriteError(slot piv.Slot, operation, stage string, priorMutation, keyChanged bool, err error) error {
	if priorMutation || internalutil.CardWriteMayHaveChanged(err) {
		return mutationError(slot, operation, stage, keyChanged, err)
	}
	return fmt.Errorf("yubikey: %s slot %s at %s: %w", operation, slot, stage, err)
}

// legacyStorage permits the nonstandard certificate-slot convention only on
// positively identified NEO/4 applets. Other failures must not trigger fallback.
func legacyStorage(client *piv.Client, err error) bool {
	if !iso7816.IsStatus(err, iso7816.SwFileNotFound) && !iso7816.IsStatus(err, iso7816.SwWrongData) {
		return false
	}
	version, versionErr := readVersion(client)
	return versionErr == nil && (strings.HasPrefix(version, "1.") || strings.HasPrefix(version, "3.") || strings.HasPrefix(version, "4."))
}

type replacementPublicStorage struct {
	tag            uint
	checkMetadata  bool
	unavailable    error
	retainedMarker bool
}

func isStandaloneUnsupported(err error) bool {
	return iso7816.IsStatus(err, iso7816.SwWrongData) || isMetadataUnsupported(err)
}

// inspectStandaloneStorage checks ownership without writing to a tag that
// other applications may also use. A successful, nonempty read must parse as a
// complete managed record before any caller may overwrite it.
func inspectStandaloneStorage(client *piv.Client, slot piv.Slot, tag uint) (owned, marked bool, unavailable error, err error) {
	data, err := client.GetData(tag)
	switch {
	case isNotFound(err):
		return false, false, nil, nil
	case isStandaloneUnsupported(err):
		return false, false, err, nil
	case err != nil:
		return false, false, nil, err
	}
	if parseReplacementMarker(slot, data).kind != 0 {
		return false, true, nil, nil
	}
	_, err = piv.ParseManagedPublicKeyObject(data)
	if errors.Is(err, piv.ErrPublicKeyNotFound) {
		return false, false, nil, nil
	}
	if err != nil {
		return false, false, nil, fmt.Errorf("yubikey: standalone public key object %06X cannot be replaced: %w", tag, err)
	}
	return true, false, nil, nil
}

func (a *Adapter) prepareKeyReplacement(session *adapters.Session, slot piv.Slot, operation string) (replacementPublicStorage, error) {
	var storage replacementPublicStorage
	tag, err := PublicKeyObjectID(slot)
	if err != nil {
		return storage, err
	}
	owned, marked, unavailable, err := inspectStandaloneStorage(session.Client, slot, tag)
	if err != nil {
		return storage, fmt.Errorf("%s slot %s: inspect standalone public key storage: %w", operation, slot, err)
	}
	metadata, metaErr := readSlotMetadata(session.Client, slot)
	empty := isNotFound(metaErr)
	if metaErr != nil && !empty && !isMetadataUnsupported(metaErr) {
		return storage, fmt.Errorf("%s slot %s: read slot metadata: %w", operation, slot, metaErr)
	}
	checkMetadata := metaErr == nil || empty
	// When the old key lacks public metadata, qualify backup storage before
	// replacement even though the new key may expose its public component.
	qualifyFallback := metadata.PublicKey == nil && !empty
	if qualifyFallback && unavailable != nil {
		if !legacyStorage(session.Client, unavailable) {
			return storage, fmt.Errorf("%s slot %s: standalone public key storage unavailable: %w", operation, slot, unavailable)
		}
		tag, unavailable = 0, nil
	}
	storage = replacementPublicStorage{tag: tag, checkMetadata: checkMetadata, unavailable: unavailable, retainedMarker: marked}
	var standaloneData []byte
	if owned || qualifyFallback && tag != 0 && !marked {
		standaloneData = iso7816.EncodeTLV(0x53, nil)
	}
	preparation := keyReplacementPreparation{
		standaloneData: standaloneData, clearStandard: true, allowLegacyStorage: !owned,
	}
	return a.startKeyReplacement(session, slot, operation, storage, preparation)
}

type keyReplacementPreparation struct {
	standaloneData     []byte
	clearStandard      bool
	allowLegacyStorage bool
	verifyMarker       bool
}

func (a *Adapter) startKeyReplacement(session *adapters.Session, slot piv.Slot, operation string, storage replacementPublicStorage, preparation keyReplacementPreparation) (replacementPublicStorage, error) {
	if err := session.AuthenticateManagementKey(a); err != nil {
		return storage, fmt.Errorf("authenticate management key: %w", err)
	}
	// Invalidate old public evidence before the private command. Preserve
	// any existing replacement marker on normal reprovisioning until the
	// new key is confirmed. Deletion by replacement first writes its intent.
	if preparation.standaloneData != nil {
		if err := session.Client.PutData(storage.tag, preparation.standaloneData); err != nil {
			if preparation.verifyMarker && (isNotFound(err) || isStandaloneUnsupported(err)) {
				return storage, fmt.Errorf("%w: %w", ErrKeyReplacementStorageUnavailable, err)
			}
			if !preparation.allowLegacyStorage || !legacyStorage(session.Client, err) {
				return storage, mutationError(slot, operation, "qualify and clear public storage", false, err)
			}
			storage.tag = 0
		}
		if preparation.verifyMarker {
			if err := verifyReplacementStorage(session.Client, storage.tag, preparation.standaloneData); err != nil {
				return storage, mutationError(slot, operation, "verify replacement intent", false, err)
			}
		}
	}
	if preparation.clearStandard {
		if err := session.Client.DeleteCertificate(slot); err != nil {
			return storage, mutationError(slot, operation, "clear previous certificate", false, err)
		}
		if preparation.verifyMarker {
			empty, err := inspectReplacementStandard(session.Client, slot)
			if err != nil {
				return storage, mutationError(slot, operation, "verify previous certificate and public data were cleared", false, err)
			}
			if !empty {
				return storage, mutationError(slot, operation, "verify previous certificate and public data were cleared", false, errors.New("standard slot object still contains public data"))
			}
		}
	}
	return storage, nil
}

func (s replacementPublicStorage) store(client *piv.Client, slot piv.Slot, algorithm byte, key crypto.PublicKey) error {
	if s.checkMetadata {
		metadata, err := readSlotMetadata(client, slot)
		if err != nil {
			return err
		}
		if metadata.Algorithm != algorithm {
			return piv.ErrPublicKeyConflict
		}
		if metadata.PublicKey != nil {
			if !piv.PublicKeysEqual(metadata.PublicKey, key) {
				return piv.ErrPublicKeyConflict
			}
			if !s.retainedMarker {
				return nil
			}
			empty := iso7816.EncodeTLV(0x53, nil)
			if err := client.PutData(s.tag, empty); err != nil {
				return err
			}
			err := verifyReplacementStorage(client, s.tag, empty)
			if isNotFound(err) {
				return nil
			}
			return err
		}
		// The replacement can expose its algorithm without a public key.
		// The preflight has already checked the fallback location.
		if s.unavailable != nil {
			return fmt.Errorf("yubikey: metadata omitted the public key and standalone storage is unavailable: %w", s.unavailable)
		}
	}
	if !s.retainedMarker {
		return storePublicKey(client, s.tag, slot, algorithm, key)
	}
	data, err := piv.EncodePublicKeyObject(algorithm, key)
	if err != nil {
		return err
	}
	if err := client.PutData(s.tag, data); err != nil {
		return err
	}
	return verifyReplacementStorage(client, s.tag, data)
}

func storePublicKey(client *piv.Client, tag uint, slot piv.Slot, algorithm byte, key crypto.PublicKey) error {
	if tag == 0 {
		return client.StoreGeneratedPublicKey(slot, algorithm, key)
	}
	data, err := piv.EncodePublicKeyObject(algorithm, key)
	if err != nil {
		return err
	}
	return client.PutData(tag, data)
}
