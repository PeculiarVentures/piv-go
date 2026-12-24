package sim

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"maps"
	"math/big"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	fusionPrivateComponent = 0x48 // Second byte of the outer 7F48 tag.
	fusionPublicComponent  = 0x49 // Second byte of the outer 7F49 tag.
)

// A staged import belongs to one target and authorization sequence. Each
// update copies this value. Its byte slices own immutable component copies.
type fusionImportState struct {
	target    uint
	algorithm byte
	next      int
	parts     [7][]byte
}

type fusionImportField struct {
	outer, tag byte
	width      int
	exact      []byte
}

var fusionImportFields = map[byte][]fusionImportField{
	piv.AlgRSA2048: fusionRSAImportFields(256),
	piv.AlgRSA3072: fusionRSAImportFields(384),
	piv.AlgECCP256: fusionECImportFields(fusionP256Parameters, 32),
	piv.AlgECCP384: fusionECImportFields(fusionP384Parameters(), 48),
}

func fusionRSAImportFields(width int) []fusionImportField {
	return []fusionImportField{
		{outer: fusionPrivateComponent, tag: 0x92, width: width / 2}, // p
		{outer: fusionPrivateComponent, tag: 0x93, width: width / 2}, // q
		{outer: fusionPrivateComponent, tag: 0x94, width: width / 2}, // qInv
		{outer: fusionPrivateComponent, tag: 0x95, width: width / 2}, // dP
		{outer: fusionPrivateComponent, tag: 0x96, width: width / 2}, // dQ
		{outer: fusionPublicComponent, tag: 0x81, width: width},      // N
		{outer: fusionPublicComponent, tag: 0x82, width: 3, exact: []byte{1, 0, 1}},
	}
}

func fusionP384Parameters() []iso7816.TLV {
	curve := elliptic.P384()
	params := curve.Params()
	return []iso7816.TLV{
		{Tag: 0x81, Value: params.P.Bytes()},
		{Tag: 0x82, Value: new(big.Int).Sub(params.P, big.NewInt(3)).Bytes()},
		{Tag: 0x83, Value: params.B.Bytes()},
		{Tag: 0x84, Value: internalutil.MustEncodeUncompressedPoint(curve, params.Gx, params.Gy)},
		{Tag: 0x85, Value: params.N.Bytes()},
		{Tag: 0x87, Value: []byte{0, 1}},
	}
}

func fusionECImportFields(parameters []iso7816.TLV, width int) []fusionImportField {
	fields := make([]fusionImportField, 0, len(parameters)+2)
	for _, parameter := range parameters {
		fields = append(fields, fusionImportField{
			outer: fusionPublicComponent, tag: byte(parameter.Tag), width: len(parameter.Value), exact: parameter.Value,
		})
	}
	return append(fields,
		fusionImportField{outer: fusionPublicComponent, tag: 0x86, width: 2*width + 1},
		fusionImportField{outer: fusionPrivateComponent, tag: 0x90, width: width},
	)
}

func fusionKeyWriteCommand(cmd apdu.Command) bool {
	if cmd.CLA&^0x10 != 0 || cmd.INS != 0xdb || cmd.P1 != 0x3f || cmd.P2 != 0xff {
		return false
	}
	selector, _, ok := parseSelector(cmd.Data, 0x5c)
	return ok && len(selector) == 3 && profile.FusionResettableGenerationTag(fusionTag(selector))
}

func fusionWriteImportComponent(state *profile.State, session *cardSession, pending *fusionImportState, target uint, value []byte, resp modelResponse) modelResponse {
	if len(value) < 2 || value[0] != 0x7f {
		return resp
	}
	outer := value[1]
	inner, ok := profile.FixedTLV(value[1:], outer)
	if !ok || len(inner) < 5 || inner[0] != 0x80 || inner[1] != 1 {
		return resp
	}
	algorithm := inner[2]
	fields := fusionImportFields[algorithm]
	if len(fields) == 0 {
		// This includes the observed RSA-4096 vendor algorithm 30.
		return resp
	}
	if pending == nil || pending.target != target {
		pending = &fusionImportState{target: target, algorithm: algorithm}
	}
	if pending.algorithm != algorithm {
		return resp
	}
	field := fields[pending.next]
	data, ok := profile.FixedTLV(inner[3:], field.tag)
	if outer != field.outer || !ok || len(data) != field.width || (field.exact != nil && !bytes.Equal(data, field.exact)) {
		return resp
	}
	if field.tag == 0x86 {
		if _, err := ecdsa.ParseUncompressedPublicKey(fusionImportCurve(algorithm), data); err != nil {
			return resp
		}
	}
	if pending.next+1 < len(fields) {
		next := *pending
		next.parts[next.next] = bytes.Clone(data)
		next.next++
		session.fusionImport = &next
		if !isRSAAlgorithm(algorithm) && next.next == len(fusionP256Parameters) {
			if slot := fusionPrimarySlot(target); slot != 0 {
				session.fusionECReady = fusionECSetup{slot, algorithm}
			}
		}
		resp.SW = swOK
		return resp
	}
	key, ok := pending.reconstruct(data)
	if !ok {
		return resp
	}
	if before := state.FusionGeneration[target]; before.PrivatePresent || before.PublicPresent {
		resp.SW = swConditions
		return resp
	}
	der, err := key.MarshalPKCS8()
	if err != nil {
		return resp
	}
	objects := maps.Clone(state.FusionGeneration)
	if objects == nil {
		objects = make(map[uint]profile.FusionGenerationObject)
	}
	objects[target] = profile.FusionGenerationObject{
		FusionGenerationState: profile.FusionGenerationState{PrivatePresent: true, PublicPresent: true},
		Algorithm:             algorithm,
		PrivateKeyPKCS8:       der,
		Imported:              true,
	}
	state.FusionGeneration = objects
	resp.SW = swOK
	return resp
}

func fusionImportCurve(algorithm byte) elliptic.Curve {
	if algorithm == piv.AlgECCP256 {
		return elliptic.P256()
	}
	return elliptic.P384()
}

func (pending *fusionImportState) reconstruct(final []byte) (cardcrypto.Key, bool) {
	algorithm := profile.FusionImportAlgorithm(pending.algorithm)
	parts := pending.parts
	if isRSAAlgorithm(pending.algorithm) {
		// The vendor sends qInv before dP and dQ. ImportRSACRT expects it last.
		key, err := cardcrypto.ImportRSACRT(algorithm, [5][]byte{parts[0], parts[1], parts[3], parts[4], parts[2]})
		if err != nil {
			return cardcrypto.Key{}, false
		}
		public := key.Public().(*rsa.PublicKey)
		return key, bytes.Equal(public.N.Bytes(), parts[5]) // The exponent was checked on receipt.
	}
	key, err := cardcrypto.ImportECDSA(algorithm, final)
	if err != nil {
		return cardcrypto.Key{}, false
	}
	point, err := key.Public().(*ecdsa.PublicKey).Bytes()
	return key, err == nil && bytes.Equal(point, parts[6])
}
