package yubikey

import (
	"crypto"
	"errors"
	"fmt"
	"strings"

	"github.com/PeculiarVentures/piv-go/adapters"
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
	return &adapters.SlotMutationError{Slot: slot, Operation: operation, Stage: stage, PrivateKeyMayHaveChanged: keyChanged, Err: err}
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
	tag         uint
	native      bool
	unavailable error
}

func isStandaloneUnsupported(err error) bool {
	return iso7816.IsStatus(err, iso7816.SwWrongData) || isMetadataUnsupported(err)
}

// inspectStandaloneStorage checks ownership without writing to a tag that
// other applications may also use. A successful, nonempty read must parse as a
// complete managed record before any caller may overwrite it.
func inspectStandaloneStorage(client *piv.Client, tag uint) (owned bool, unavailable error, err error) {
	data, err := client.GetData(tag)
	switch {
	case isNotFound(err):
		return false, nil, nil
	case isStandaloneUnsupported(err):
		return false, err, nil
	case err != nil:
		return false, nil, err
	}
	_, err = piv.ParseManagedPublicKeyObject(data)
	if errors.Is(err, piv.ErrPublicKeyNotFound) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, fmt.Errorf("yubikey: standalone public key object %06X cannot be replaced: %w", tag, err)
	}
	return true, nil, nil
}

func (a *Adapter) prepareKeyReplacement(session *adapters.Session, slot piv.Slot, operation string) (replacementPublicStorage, error) {
	var storage replacementPublicStorage
	tag, err := PublicKeyObjectID(slot)
	if err != nil {
		return storage, err
	}
	owned, unavailable, err := inspectStandaloneStorage(session.Client, tag)
	if err != nil {
		return storage, fmt.Errorf("%s slot %s: inspect standalone public key storage: %w", operation, slot, err)
	}
	metadata, metaErr := readSlotMetadata(session.Client, slot)
	if metaErr != nil && !isNotFound(metaErr) && !isMetadataUnsupported(metaErr) {
		return storage, fmt.Errorf("%s slot %s: read slot metadata: %w", operation, slot, metaErr)
	}
	native := metadata.PublicKey != nil || isNotFound(metaErr)
	if !native && unavailable != nil {
		if !legacyStorage(session.Client, unavailable) {
			return storage, fmt.Errorf("%s slot %s: standalone public key storage unavailable: %w", operation, slot, unavailable)
		}
		tag = 0
	}
	if err := session.AuthenticateManagementKey(a); err != nil {
		return storage, fmt.Errorf("authenticate management key: %w", err)
	}
	// Invalidate existing public evidence before replacing the private key,
	// so an ambiguous private command response cannot leave a stale copy.
	if owned || !native && tag != 0 {
		if err := session.Client.PutData(tag, iso7816.EncodeTLV(0x53, nil)); err != nil {
			if owned || !legacyStorage(session.Client, err) {
				return storage, mutationError(slot, operation, "qualify and clear public storage", false, err)
			}
			tag = 0
		}
	}
	if err := session.Client.DeleteCertificate(slot); err != nil {
		return storage, mutationError(slot, operation, "clear previous certificate", false, err)
	}
	return replacementPublicStorage{tag: tag, native: native, unavailable: unavailable}, nil
}

func (s replacementPublicStorage) store(client *piv.Client, slot piv.Slot, algorithm byte, key crypto.PublicKey) error {
	if s.native {
		metadata, err := readSlotMetadata(client, slot)
		if err != nil {
			return err
		}
		if metadata.PublicKey != nil {
			if !piv.PublicKeysEqual(metadata.PublicKey, key) {
				return piv.ErrPublicKeyConflict
			}
			return nil
		}
		if metadata.Algorithm != algorithm {
			return piv.ErrPublicKeyConflict
		}
		// An empty slot established support for metadata but could not
		// establish whether the replacement exposes its public component.
		// The standalone tag was already checked before replacing the key.
		if s.unavailable != nil {
			return fmt.Errorf("yubikey: metadata omitted the public key and standalone storage is unavailable: %w", s.unavailable)
		}
	}
	return storePublicKey(client, s.tag, slot, algorithm, key)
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

// preservePublicKey returns true only for the adapter's legacy shared-object
// path. The caller must already have inspected the standalone object.
func preservePublicKey(session *adapters.Session, slot piv.Slot, algorithm byte, key crypto.PublicKey) (bool, error) {
	tag, err := PublicKeyObjectID(slot)
	if err != nil {
		return false, err
	}
	err = storePublicKey(session.Client, tag, slot, algorithm, key)
	if err == nil {
		return false, nil
	}
	if legacyStorage(session.Client, err) {
		return true, nil
	}
	return false, err
}
