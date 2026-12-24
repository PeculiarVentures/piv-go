package internal

import (
	"crypto/elliptic"
	"math/big"

	"github.com/PeculiarVentures/piv-go/iso7816"
)

// SafeNetP256Parameters returns the P-256 domain parameters in the order
// used by the SafeNet generation setup.
func SafeNetP256Parameters() []iso7816.TLV {
	return safeNetECParameters(elliptic.P256())
}

// SafeNetP384Parameters returns the P-384 domain parameters in the order
// used by SafeNet Fusion private key import and generation setup.
func SafeNetP384Parameters() []iso7816.TLV {
	return safeNetECParameters(elliptic.P384())
}

func safeNetECParameters(curve elliptic.Curve) []iso7816.TLV {
	params := curve.Params()
	return []iso7816.TLV{
		{Tag: 0x81, Value: params.P.Bytes()},
		{Tag: 0x82, Value: new(big.Int).Sub(params.P, big.NewInt(3)).Bytes()},
		{Tag: 0x83, Value: params.B.Bytes()},
		{Tag: 0x84, Value: MustEncodeUncompressedPoint(curve, params.Gx, params.Gy)},
		{Tag: 0x85, Value: params.N.Bytes()},
		{Tag: 0x87, Value: []byte{0, 1}},
	}
}
