package sim

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"

	"github.com/PeculiarVentures/piv-go/emulator/catalog"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
)

// ErrInvalidCredentials means that a test kit does not match the profile.
var ErrInvalidCredentials = errors.New("sim: incomplete or invalid test credentials")

const (
	factoryPIN = "123456"
	factoryPUK = "12345678"
)

// Credentials holds explicitly supplied synthetic credentials for a test card.
type Credentials struct {
	pin string
	puk string
	mgm []byte
}

// NewCredentials copies a supplied synthetic test kit. Create validates it
// against the requested profile.
func NewCredentials(pin, puk string, mgm []byte) *Credentials {
	return &Credentials{pin: pin, puk: puk, mgm: slices.Clone(mgm)}
}

// PIN returns the kit's test PIN.
func (c Credentials) PIN() string { return c.pin }

// PUK returns the kit's test PUK, or an empty string if absent.
func (c Credentials) PUK() string { return c.puk }

// MGM returns a copy of the kit's test management key, if present.
func (c Credentials) MGM() []byte { return slices.Clone(c.mgm) }

// Format redacts the kit in human-readable diagnostics.
func (Credentials) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "sim.Credentials(redacted)") }

// NewTestCredentials generates synthetic credentials for the image's profile.
func NewTestCredentials(image catalog.ImageSpec) (*Credentials, error) {
	p, _, err := profile.Resolve(profile.Spec(image))
	if err != nil {
		return nil, err
	}
	c := &Credentials{pin: randomReference(6)}
	if p.PUK.Max != 0 {
		c.puk = randomReference(8)
	}
	if size := managementCredentialSize(p); size != 0 {
		c.mgm = make([]byte, size)
		_, _ = rand.Read(c.mgm)
	}
	return c, nil
}

// FactoryCredentials returns standard test values for exercising explicit
// factory-credential paths.
func FactoryCredentials(image catalog.ImageSpec) (*Credentials, error) {
	p, _, err := profile.Resolve(profile.Spec(image))
	if err != nil {
		return nil, err
	}
	c := &Credentials{pin: factoryPIN}
	if p.PUK.Max != 0 {
		c.puk = factoryPUK
	}
	if p.YubiKeyManagementAlgorithm != 0 {
		c.mgm = []byte(yubiKeyFactoryManagementKey)
	} else if p.MGM.Max != 0 {
		c.mgm = []byte{1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8}
	}
	return c, nil
}

func randomReference(width int) string {
	maximum := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(width)), nil)
	value, _ := rand.Int(rand.Reader, maximum)
	return fmt.Sprintf("%0*d", width, value.Int64())
}

func fillCredentials(p profile.Profile, s *profile.State, c *Credentials) error {
	if c == nil || !profile.ValidReference([]byte(c.pin)) {
		return ErrInvalidCredentials
	}
	if p.PUK.Max == 0 && c.puk != "" || p.PUK.Max != 0 && !profile.ValidReference([]byte(c.puk)) {
		return ErrInvalidCredentials
	}
	if len(c.mgm) != managementCredentialSize(p) {
		return ErrInvalidCredentials
	}
	s.PIN.Value = []byte(c.pin)
	if p.PUK.Max != 0 {
		s.PUK.Value = []byte(c.puk)
	}
	if p.YubiKeyManagementAlgorithm != 0 {
		s.ManagementAlgorithm = p.YubiKeyManagementAlgorithm
		s.ManagementKey = slices.Clone(c.mgm)
	} else if p.MGM.Max != 0 {
		s.MGM.Value = slices.Clone(c.mgm)
	}
	return nil
}

func managementCredentialSize(p profile.Profile) int {
	if p.MGM.Max != 0 {
		return 16
	}
	return profile.ManagementKeySize(p.YubiKeyManagementAlgorithm)
}
