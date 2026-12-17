package safenet

import (
	"errors"
	"fmt"
	"strings"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var adminAID = []byte{
	0xA0, 0x00, 0x00, 0x03, 0x08,
	0x00, 0x00, 0x10, 0x00,
	0x02, 0x00,
}

var defaultManagementKey = []byte{
	0x01, 0x02, 0x03, 0x04,
	0x05, 0x06, 0x07, 0x08,
	0x01, 0x02, 0x03, 0x04,
	0x05, 0x06, 0x07, 0x08,
}

const (
	defaultPIN                 = "123456"
	defaultPUK                 = "12345678"
	defaultManagementAlgorithm = piv.AlgAES128
)

// Adapter implements vendor-specific behavior for SafeNet tokens.
type Adapter struct{}

// NewAdapter creates a new SafeNet adapter.
func NewAdapter() *Adapter {
	return &Adapter{}
}

// Register registers the SafeNet adapter in a caller-provided registry.
func Register(registry *adapters.Registry) {
	registry.Register(NewAdapter())
}

// Name returns the adapter name.
func (a *Adapter) Name() string {
	return "safenet"
}

// MatchReader reports whether the adapter should handle the specified reader.
func (a *Adapter) MatchReader(readerName string) bool {
	name := strings.ToLower(readerName)
	return strings.Contains(name, "safenet") || strings.Contains(name, "etoken")
}

func isFusionReader(readerName string) bool {
	name := " " + strings.Join(strings.Fields(strings.ToLower(readerName)), " ") + " "
	return strings.Contains(name, " etoken fusion ") || strings.Contains(name, " safenet fusion ")
}

// CHUID returns the token CHUID object for SafeNet tokens.
//
// SafeNet can expose CHUID at the standard PIV address and at a vendor alias.
// Prefer the standard address and try the alias when GET DATA itself returns
// 6A82 or 6A80 for the standard CHUID.
func (a *Adapter) CHUID(session *adapters.Session) ([]byte, error) {
	if err := session.Client.Select(); err != nil {
		return nil, fmt.Errorf("safenet: select PIV application: %w", err)
	}

	chuid, err := session.Client.GetData(piv.ObjectCHUID)
	if err == nil {
		return chuid, nil
	}
	status, _ := piv.CommandResponseStatus(err)
	if status == iso7816.SwFileNotFound || status == iso7816.SwWrongData {
		return readPublicObject(session.Client, safeNetCHUIDAlias)
	}
	return nil, err
}

// IsCHUIDNotFound reports whether an error from Adapter.CHUID represents
// confirmed absence from a direct GET DATA status.
func IsCHUIDNotFound(err error) bool {
	status, _ := piv.CommandResponseStatus(err)
	var missingAlias missingCHUIDAliasError
	return status == iso7816.SwFileNotFound || status == iso7816.SwReferencedDataNotFound || errors.As(err, &missingAlias)
}

// Capabilities reports how SafeNet support is split between standard PIV flows
// and vendor-specific overrides.
func (a *Adapter) Capabilities() adapters.CapabilityReport {
	return adapters.NewCapabilityReport(a, map[adapters.CapabilityID]adapters.CapabilityOverride{
		adapters.CapabilityInitializeToken:     {Notes: "supports SafeNet initialization with trace-aligned emulator and live-card flows"},
		adapters.CapabilityGenerateKey:         {Notes: "requires SafeNet generation metadata and mirror objects"},
		adapters.CapabilityDeleteKey:           {Notes: "uses SafeNet vendor slot reset and clears standard and mirror objects"},
		adapters.CapabilityReadCertificate:     {Notes: "falls back to SafeNet mirror objects"},
		adapters.CapabilityWriteCertificate:    {Notes: "writes both standard and mirror objects"},
		adapters.CapabilityDeleteCertificate:   {Notes: "preserves public key state when possible"},
		adapters.CapabilityReadSerialNumber:    {Support: adapters.CapabilityVendor, Notes: "reads SafeNet hardware serial through vendor GET DATA object 0x0104"},
		adapters.CapabilityReadTokenLabel:      {Support: adapters.CapabilityVendor, Notes: "reads SafeNet vendor label from object 0x5FFF12 after PIV select"},
		adapters.CapabilityInspectSlots:        {Notes: "uses SafeNet mirror fallback for slot state"},
		adapters.CapabilityPINStatus:           {Support: adapters.CapabilityVendor, Notes: "reads configured and remaining PIN retries from SafeNet metadata FF8180"},
		adapters.CapabilityPUKStatus:           {Support: adapters.CapabilityVendor, Notes: "reads configured and remaining PUK retries from SafeNet metadata FF8181"},
		adapters.CapabilityManagementKeyStatus: {Support: adapters.CapabilityVendor, Notes: "reads SafeNet MGM retry state from vendor-specific object FF840B"},
		adapters.CapabilityChangeManagementKey: {Notes: "uses SafeNet admin object FF840B"},
		adapters.CapabilityResetSlot:           {Notes: "uses the same vendor deletion and object cleanup as Delete Key"},
		adapters.CapabilityResetToken:          {Notes: "clears SafeNet vendor objects and restores the default management key"},
	})
}
