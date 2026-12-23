package safenet

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"math/big"

	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	fusionImportRSAExponent = 65537
	publicKeyComponent      = 0x7F49
	privateKeyComponent     = 0x7F48
)

func validatedImportKey(algorithm byte, privateKey crypto.PrivateKey) (crypto.Signer, error) {
	switch algorithm {
	case piv.AlgECCP256:
		return validatedECImportKey(elliptic.P256(), 32, privateKey)
	case piv.AlgECCP384:
		return validatedECImportKey(elliptic.P384(), 48, privateKey)
	case piv.AlgRSA2048:
		return validatedRSAImportKey(2048, privateKey)
	case piv.AlgRSA3072:
		return validatedRSAImportKey(3072, privateKey)
	default:
		return nil, ErrImportTargetUnsupported
	}
}

func validatedECImportKey(curve elliptic.Curve, width int, privateKey crypto.PrivateKey) (*ecdsa.PrivateKey, error) {
	key, ok := privateKey.(*ecdsa.PrivateKey)
	if !ok || key == nil || key.Curve != curve || key.D == nil || key.X == nil || key.Y == nil || key.D.Sign() <= 0 || key.D.BitLen() > width*8 {
		return nil, errors.New("safenet: Fusion import requires a valid ECDSA private key on the requested standard curve")
	}
	fresh, err := ecdsa.ParseRawPrivateKey(curve, key.D.FillBytes(make([]byte, width)))
	if err != nil {
		return nil, errors.New("safenet: invalid ECDSA private scalar for Fusion import")
	}
	if key.X.Cmp(fresh.X) != 0 || key.Y.Cmp(fresh.Y) != 0 {
		return nil, errors.New("safenet: ECDSA public and private key do not match")
	}
	return fresh, nil
}

func validatedRSAImportKey(bits int, privateKey crypto.PrivateKey) (*rsa.PrivateKey, error) {
	key, ok := privateKey.(*rsa.PrivateKey)
	if !ok || key == nil || key.N == nil || key.D == nil || len(key.Primes) != 2 || key.Primes[0] == nil || key.Primes[1] == nil {
		return nil, errors.New("safenet: Fusion import requires a two-prime RSA private key")
	}
	if key.E != fusionImportRSAExponent {
		return nil, errors.New("safenet: Fusion import requires RSA public exponent 65537")
	}
	p, q := key.Primes[0], key.Primes[1]
	if key.N.Sign() <= 0 || key.N.BitLen() != bits || p.Sign() <= 0 || q.Sign() <= 0 || p.BitLen() > bits/2 || q.BitLen() > bits/2 {
		return nil, errors.New("safenet: RSA component sizes do not match the Fusion import algorithm")
	}
	if key.D.Sign() <= 0 || key.D.Cmp(key.N) >= 0 || p.Cmp(q) == 0 || new(big.Int).Mul(p, q).Cmp(key.N) != 0 ||
		!p.ProbablyPrime(32) || !q.ProbablyPrime(32) {
		return nil, errors.New("safenet: inconsistent RSA private key for Fusion import")
	}
	// Build fresh CRT values from the validated inputs. Precompute can mutate
	// its receiver and consult its existing CRT fields.
	fresh := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E},
		D:         new(big.Int).Set(key.D),
		Primes:    []*big.Int{new(big.Int).Set(p), new(big.Int).Set(q)},
	}
	fresh.Precompute()
	if err := fresh.Validate(); err != nil {
		return nil, errors.New("safenet: invalid RSA private key for Fusion import")
	}
	return fresh, nil
}

type importComponent struct {
	stage string
	value []byte
}

// encodeImportComponents accepts keys built by validatedImportKey. Every
// component is ready before taking a transaction or sending the first write.
func encodeImportComponents(algorithm byte, key crypto.Signer) ([]importComponent, error) {
	switch key := key.(type) {
	case *ecdsa.PrivateKey:
		return encodeECImportComponents(algorithm, key)
	case *rsa.PrivateKey:
		return encodeRSAImportComponents(algorithm, key), nil
	default:
		return nil, errors.New("safenet: unsupported Fusion import private key")
	}
}

func encodeECImportComponents(algorithm byte, key *ecdsa.PrivateKey) ([]importComponent, error) {
	point, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, errors.New("safenet: could not encode the EC import point")
	}
	scalar, err := key.Bytes()
	if err != nil {
		return nil, errors.New("safenet: could not encode the EC import scalar")
	}
	parameters := internalutil.SafeNetP256Parameters()
	if algorithm == piv.AlgECCP384 {
		parameters = internalutil.SafeNetP384Parameters()
	}
	stages := map[uint]string{
		0x81: "import EC field prime",
		0x82: "import EC curve coefficient a",
		0x83: "import EC curve coefficient b",
		0x84: "import EC base point",
		0x85: "import EC subgroup order",
		0x87: "import EC cofactor",
	}
	components := make([]importComponent, 0, len(parameters)+2)
	for _, parameter := range parameters {
		stage := stages[parameter.Tag]
		components = append(components, importComponent{stage, encodeKeyComponent(publicKeyComponent, algorithm, parameter.Tag, parameter.Value)})
	}
	return append(components,
		importComponent{"import EC public point", encodeKeyComponent(publicKeyComponent, algorithm, 0x86, point)},
		importComponent{"import EC private scalar", encodeKeyComponent(privateKeyComponent, algorithm, 0x90, scalar)},
	), nil
}

func encodeRSAImportComponents(algorithm byte, key *rsa.PrivateKey) []importComponent {
	primeWidth := key.Size() / 2
	components := []importComponent{
		{"import RSA prime p", encodeKeyComponent(privateKeyComponent, algorithm, 0x92, key.Primes[0].FillBytes(make([]byte, primeWidth)))},
		{"import RSA prime q", encodeKeyComponent(privateKeyComponent, algorithm, 0x93, key.Primes[1].FillBytes(make([]byte, primeWidth)))},
		{"import RSA CRT coefficient", encodeKeyComponent(privateKeyComponent, algorithm, 0x94, key.Precomputed.Qinv.FillBytes(make([]byte, primeWidth)))},
		{"import RSA CRT exponent dP", encodeKeyComponent(privateKeyComponent, algorithm, 0x95, key.Precomputed.Dp.FillBytes(make([]byte, primeWidth)))},
		{"import RSA CRT exponent dQ", encodeKeyComponent(privateKeyComponent, algorithm, 0x96, key.Precomputed.Dq.FillBytes(make([]byte, primeWidth)))},
		{"import RSA public modulus", encodeKeyComponent(publicKeyComponent, algorithm, 0x81, key.N.Bytes())},
		{"import RSA public exponent", encodeKeyComponent(publicKeyComponent, algorithm, 0x82, big.NewInt(int64(key.E)).Bytes())},
	}
	return components
}
