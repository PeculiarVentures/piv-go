// Package catalog describes offline PIV emulator profiles and synthetic images.
//
// This package is experimental. Catalog lookups return copies.
package catalog

import (
	"fmt"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
)

// Catalog is the read-only catalog of profiles, images and artifacts.
type Catalog struct{}

// Builtin returns the catalog compiled into the emulator.
func Builtin() *Catalog { return &Catalog{} }

// Version is a major, minor and patch version. A nil version is unknown.
type Version = profile.Version

// Source records the provenance of an artifact or a profile.
type Source = profile.Source

// ImageSpec describes an initial image over a built-in profile.
type ImageSpec = profile.Spec

// CellSpec describes an initial cell, using either an artifact ID or inline bytes.
type CellSpec = profile.CellSpec

// FusionGenerationState seeds the presence of the SafeNet 7F48 and 7F49 objects.
type FusionGenerationState = profile.FusionGenerationState

// RetrySpec optionally overrides initial PIN, PUK and management retry counters.
type RetrySpec = profile.RetrySpec

// RetryInit configures a supported credential's maximum and remaining attempts.
type RetryInit = profile.RetryInit

const (
	FormatPIV53          = profile.PIV53
	FormatRaw            = profile.Raw
	FormatCertificateDER = profile.CertificateDER
	FormatAbsent         = profile.Absent
	// FormatMalformed supplies a deliberately malformed negative test vector.
	FormatMalformed = profile.Malformed
)

// CellInfo describes the formats and maximum size, in bytes, for a named cell.
type CellInfo struct {
	Format                string
	AcceptsCertificateDER bool
	MaxSize               int
}

// RetryInfo describes the supported retry bounds and default. Zero values
// indicate that the profile has no configurable counter for this credential.
type RetryInfo struct {
	Min     int
	Max     int
	Default int
}

// ProfileInfo describes a built-in model and its image configuration.
type ProfileInfo struct {
	ID         string
	Driver     string
	ReaderName string
	AdapterKey string
	ATR        []byte
	Firmware   *Version
	PIVVersion *Version
	Cells      map[string]CellInfo
	PIN        RetryInfo
	PUK        RetryInfo
	MGM        RetryInfo
	HasPUK     bool
	// ManagementKeyBytes is the credential length for a newly created card.
	// A card can support management authentication without a retry counter.
	ManagementKeyBytes int
	Source             Source
}

// ImageInfo describes a built-in image.
type ImageInfo struct {
	ID          string
	ProfileID   string
	Description string
}

// ArtifactInfo describes a synthetic artifact and contains its bytes.
type ArtifactInfo struct {
	ID     string
	Format string
	Data   []byte
	Source Source
}

// Profiles lists the profiles in ID order.
func (c *Catalog) Profiles() []ProfileInfo {
	ids := profile.ProfileIDs()
	result := make([]ProfileInfo, 0, len(ids))
	for _, id := range ids {
		info, _ := c.Profile(id)
		result = append(result, info)
	}
	return result
}

// Profile looks up a profile description by ID.
func (*Catalog) Profile(id string) (ProfileInfo, bool) {
	p, ok := profile.Lookup(id)
	if !ok {
		return ProfileInfo{}, false
	}
	info := ProfileInfo{
		ID: p.ID, Driver: p.Driver, ReaderName: p.ReaderName, AdapterKey: p.AdapterKey,
		ATR: p.ATR, Firmware: p.Firmware, PIVVersion: p.PIVVersion, Source: p.Source,
		Cells:  make(map[string]CellInfo, len(p.Cells)),
		PIN:    RetryInfo{p.PIN.Min, p.PIN.Max, p.PIN.Default},
		PUK:    RetryInfo{p.PUK.Min, p.PUK.Max, p.PUK.Default},
		MGM:    RetryInfo{p.MGM.Min, p.MGM.Max, p.MGM.Default},
		HasPUK: p.PUK.Max != 0,
	}
	if p.MGM.Max != 0 {
		info.ManagementKeyBytes = 16
	} else {
		info.ManagementKeyBytes = profile.ManagementKeySize(p.YubiKeyManagementAlgorithm)
	}
	for name, rule := range p.Cells {
		info.Cells[name] = CellInfo{rule.Format, rule.WrapDER, rule.MaxSize}
	}
	return info, true
}

// Images lists built-in images in ID order.
func (*Catalog) Images() []ImageInfo {
	ids := profile.ImageIDs()
	result := make([]ImageInfo, 0, len(ids))
	for _, id := range ids {
		i, _ := profile.LookupImage(id)
		result = append(result, ImageInfo{i.Spec.ID, i.Spec.ProfileID, i.Description})
	}
	return result
}

// Image returns an independent image specification by ID.
func (*Catalog) Image(id string) (ImageSpec, error) {
	i, ok := profile.LookupImage(id)
	if !ok {
		return ImageSpec{}, fmt.Errorf("catalog: unknown image ID")
	}
	return i.Spec, nil
}

// Artifact looks up a synthetic artifact by ID and returns independent bytes.
func (*Catalog) Artifact(id string) (ArtifactInfo, bool) {
	a, ok := profile.LookupArtifact(id)
	return ArtifactInfo{a.ID, a.Format, a.Data, a.Source}, ok
}

// Validate checks an image against the built-in catalog.
func (*Catalog) Validate(image ImageSpec) error { return Validate(image) }

// Validate checks the initial cells and counters in an image.
func Validate(image ImageSpec) error {
	_, _, err := profile.Resolve(image)
	return err
}
