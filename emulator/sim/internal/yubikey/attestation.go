package yubikey

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const attestationReference = byte(0xf9)

// These published test fixtures identify simulator attestation. Their private
// material is shared by virtual cards and provides no hardware trust.
//
//go:embed artifacts/*
var syntheticAttestationFiles embed.FS

type attestationIssuer struct {
	key       crypto.Signer
	public    crypto.PublicKey
	cert      *x509.Certificate
	algorithm byte
	signature pkix.AlgorithmIdentifier
	hash      crypto.Hash
}

var loadSyntheticIssuers = sync.OnceValues(func() (map[byte]attestationIssuer, error) {
	issuers := make(map[byte]attestationIssuer)
	for _, option := range []struct {
		algorithm byte
		name      string
		signature pkix.AlgorithmIdentifier
		hash      crypto.Hash
	}{
		{piv.AlgRSA2048, "", pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, Parameters: asn1.RawValue{Tag: 5}}, crypto.SHA256},
		{piv.AlgECCP256, "p256", pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}, crypto.SHA256},
		{piv.AlgECCP384, "p384", pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}, crypto.SHA256},
		{piv.AlgMLDSA87, "mldsa87", pkix.AlgorithmIdentifier{Algorithm: piv.MLDSAOID87}, crypto.Hash(0)},
	} {
		prefix := "artifacts/synthetic-attestation"
		if option.name != "" {
			prefix += "-" + option.name
		}
		keyPEM, err := syntheticAttestationFiles.ReadFile(prefix + "-key.pem")
		if err != nil {
			return nil, err
		}
		certDER, err := syntheticAttestationFiles.ReadFile(prefix + "-cert.der")
		if err != nil {
			return nil, err
		}
		key, public, err := parseAttestationKey(option.algorithm, keyPEM)
		if err != nil {
			return nil, err
		}
		if algorithm, err := piv.PublicKeyAlgorithm(public); err != nil || algorithm != option.algorithm {
			return nil, fmt.Errorf("synthetic attestation key has an unexpected algorithm")
		}
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			return nil, err
		}
		certificatePublic, err := piv.CertificateSubjectPublicKey(cert)
		if err != nil || !piv.PublicKeysEqual(certificatePublic, public) {
			return nil, fmt.Errorf("synthetic attestation certificate and key differ")
		}
		issuers[option.algorithm] = attestationIssuer{key, public, cert, option.algorithm, option.signature, option.hash}
	}
	return issuers, nil
})

func parseAttestationKey(algorithm byte, encoded []byte) (crypto.Signer, crypto.PublicKey, error) {
	block, rest := pem.Decode(encoded)
	if block == nil || len(rest) != 0 {
		return nil, nil, fmt.Errorf("invalid synthetic attestation private key fixture")
	}
	if algorithm == piv.AlgMLDSA87 {
		if block.Type != "ML-DSA-87 SEED" || len(block.Bytes) != mldsa87.SeedSize {
			return nil, nil, fmt.Errorf("invalid synthetic ML-DSA-87 attestation seed fixture")
		}
		public, private := mldsa87.NewKeyFromSeed((*[mldsa87.SeedSize]byte)(block.Bytes))
		return private, &piv.OpaquePublicKey{Algorithm: piv.AlgMLDSA87, Raw: public.Bytes()}, nil
	}
	if block.Type != "PRIVATE KEY" {
		return nil, nil, fmt.Errorf("invalid synthetic attestation private key fixture")
	}
	private, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, ok := private.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("synthetic attestation key does not support signing")
	}
	if rsaKey, ok := key.(*rsa.PrivateKey); ok {
		rsaKey.Precompute()
	}
	return key, key.Public(), nil
}

func syntheticIssuer(algorithm byte) (attestationIssuer, error) {
	if algorithm == 0 {
		algorithm = piv.AlgRSA2048
	}
	issuers, err := loadSyntheticIssuers()
	if err != nil {
		return attestationIssuer{}, err
	}
	issuer, exists := issuers[algorithm]
	if !exists {
		return attestationIssuer{}, fmt.Errorf("unsupported synthetic attestation algorithm %02X", algorithm)
	}
	return issuer, nil
}

func readAttestationCertificate(x *driver.Exchange) (driver.Reply, error) {
	_, rest, ok := driver.ParseSelector(x.Command.Data, 0x5c)
	if !ok || len(rest) != 0 {
		return driver.Status(driver.SWWrongData), nil
	}
	issuer, err := syntheticIssuer(x.AttestationAlgorithm)
	if err != nil {
		return driver.Reply{}, err
	}
	return driver.Reply{
		Data: profile.CertificateCell(issuer.cert.Raw).Data,
		SW:   driver.SWOK, Selector: "5FFF01",
	}, nil
}

func attestationMetadata(algorithm byte) (driver.Reply, error) {
	issuer, err := syntheticIssuer(algorithm)
	if err != nil {
		return driver.Reply{}, err
	}
	public, err := driver.KeyPublicTemplate(issuer.algorithm, issuer.public)
	if err != nil {
		return driver.Reply{}, err
	}
	return slotMetadata(profile.Slot{
		PrivateKey: "present", Algorithm: issuer.algorithm, PublicKey: public,
		PINPolicy: piv.PinPolicyOnce, TouchPolicy: piv.TouchPolicyNever, Imported: true,
	}, piv.Slot(attestationReference))
}

func attestKey(p model, x *driver.Exchange) (driver.Reply, error) {
	cmd := x.Command
	reply := driver.Reply{SW: driver.SWWrongData, Selector: piv.Slot(cmd.P1).String()}
	if len(cmd.Data) != 0 {
		return reply, nil
	}
	slot, exists := x.State.Slots[cmd.P1]
	if !exists || slot.PrivateKey != "present" || slot.Imported {
		return reply, nil
	}
	object := append(iso7816.EncodeTLV(0x80, []byte{slot.Algorithm}), slot.PublicKey...)
	public, err := piv.ParsePublicKeyObject(iso7816.EncodeTLV(0x53, object))
	if err != nil {
		return driver.Reply{}, err
	}
	issuer, err := syntheticIssuer(x.AttestationAlgorithm)
	if err != nil {
		return driver.Reply{}, err
	}
	maxSerial := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	serial, err := rand.Int(rand.Reader, maxSerial)
	if err != nil {
		return driver.Reply{}, err
	}
	serial.Add(serial, big.NewInt(1))
	deviceSerial, err := asn1.Marshal(new(big.Int).SetUint64(uint64(x.Serial)))
	if err != nil {
		return driver.Reply{}, err
	}
	extensions := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 3}, Value: p.Firmware[:]},
		{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 7}, Value: deviceSerial},
		{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}, Value: []byte{slot.PINPolicy, slot.TouchPolicy}},
		{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 9}, Value: []byte{0x03}}, // USB-C keychain form factor.
	}
	certificate, err := createAttestationCertificate(issuer, serial, cmd.P1, public, extensions)
	if err != nil {
		return driver.Reply{}, err
	}
	reply.Data, reply.SW = certificate, driver.SWOK
	return reply, nil
}

// Encoding the subject SPKI directly also supports X25519, which the standard
// library's certificate creator does not accept as a subject key.
func createAttestationCertificate(issuer attestationIssuer, serial *big.Int, slot byte, public crypto.PublicKey, extensions []pkix.Extension) ([]byte, error) {
	spki, err := piv.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, err
	}
	algorithm := issuer.signature
	tbs, err := asn1.Marshal(attestationTBS{
		Version: 2, Serial: serial, Signature: algorithm,
		Issuer:    issuer.cert.Subject.ToRDNSequence(),
		Validity:  attestationValidity{issuer.cert.NotBefore, issuer.cert.NotAfter},
		Subject:   pkix.Name{CommonName: fmt.Sprintf("Synthetic piv-go attestation %02X", slot)}.ToRDNSequence(),
		PublicKey: asn1.RawValue{FullBytes: spki}, Extensions: extensions,
	})
	if err != nil {
		return nil, err
	}
	message := tbs
	if issuer.hash == crypto.SHA256 {
		digest := sha256.Sum256(tbs)
		message = digest[:]
	}
	signature, err := issuer.key.Sign(rand.Reader, message, issuer.hash)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, algorithm, asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
}

type attestationTBS struct {
	Version    int `asn1:"explicit,tag:0"`
	Serial     *big.Int
	Signature  pkix.AlgorithmIdentifier
	Issuer     pkix.RDNSequence
	Validity   attestationValidity
	Subject    pkix.RDNSequence
	PublicKey  asn1.RawValue
	Extensions []pkix.Extension `asn1:"explicit,tag:3"`
}

type attestationValidity struct {
	NotBefore time.Time
	NotAfter  time.Time
}
