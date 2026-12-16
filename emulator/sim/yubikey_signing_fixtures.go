package sim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/piv"
)

// seedYubiKeySigningFixtures initializes synthetic key and certificate pairs for
// opt-in legacy profiles whose APDU models have no native generation path.
func seedYubiKeySigningFixtures(p profile.Profile, initial *profile.State) error {
	if len(p.InitialSigningKeys) == 0 {
		return nil
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("sim: generate synthetic fixture issuer: %w", err)
	}
	issuer := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Synthetic PIV emulator issuer"},
		PublicKey: issuerKey.Public(),
	}
	for slot, algorithm := range p.InitialSigningKeys {
		reference := piv.Slot(slot)
		certCell := fmt.Sprintf("slot%02x-cert", slot)
		key, err := cardcrypto.Generate(profile.YubiKeyCryptoAlgorithm(algorithm))
		if err != nil {
			return fmt.Errorf("sim: generate slot %s signing fixture: %w", reference, err)
		}
		public := key.Public()
		template, err := yubiKeyPublicTemplate(algorithm, public)
		if err != nil {
			return fmt.Errorf("sim: encode slot %s signing fixture public key: %w", reference, err)
		}
		der, err := key.MarshalPKCS8()
		if err != nil {
			return fmt.Errorf("sim: encode slot %s signing fixture key: %w", reference, err)
		}
		certificate := &x509.Certificate{
			SerialNumber: big.NewInt(int64(slot)),
			Subject:      pkix.Name{CommonName: "Synthetic PIV emulator slot " + reference.String()},
			NotBefore:    time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     time.Date(2099, time.January, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		certDER, err := x509.CreateCertificate(rand.Reader, certificate, issuer, public, issuerKey)
		if err != nil {
			return fmt.Errorf("sim: issue slot %s signing fixture certificate: %w", reference, err)
		}
		initial.Slots[slot] = profile.Slot{
			PrivateKey:      "present",
			Algorithm:       algorithm,
			PublicKey:       template,
			PINPolicy:       profile.YubiKeyDefaultPINPolicy(reference),
			TouchPolicy:     piv.TouchPolicyNever,
			PrivateKeyPKCS8: der,
		}
		initial.Cells[certCell] = profile.CertificateCell(certDER)
	}
	return nil
}
