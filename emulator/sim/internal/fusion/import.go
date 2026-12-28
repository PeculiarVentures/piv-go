package fusion

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"

	"github.com/PeculiarVentures/piv-go/emulator/internal/cardcrypto"
	"github.com/PeculiarVentures/piv-go/emulator/internal/profile"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/apdu"
	"github.com/PeculiarVentures/piv-go/emulator/sim/internal/driver"
	internalutil "github.com/PeculiarVentures/piv-go/internal"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

const (
	privateComponent = 0x48 // Second byte of the outer 7F48 tag.
	publicComponent  = 0x49 // Second byte of the outer 7F49 tag.
)

// A staged import belongs to one target and authorization sequence. Each
// update copies this value. Its byte slices own immutable component copies.
type importState struct {
	target    uint
	algorithm byte
	next      int
	parts     [7][]byte
}

type importField struct {
	outer, tag byte
	width      int
	exact      []byte
}

var importFields = map[byte][]importField{
	piv.AlgRSA2048: rsaImportFields(256),
	piv.AlgRSA3072: rsaImportFields(384),
	piv.AlgECCP256: ecImportFields(p256Parameters, 32),
	piv.AlgECCP384: ecImportFields(internalutil.SafeNetP384Parameters(), 48),
}

func rsaImportFields(width int) []importField {
	return []importField{
		{outer: privateComponent, tag: 0x92, width: width / 2}, // p
		{outer: privateComponent, tag: 0x93, width: width / 2}, // q
		{outer: privateComponent, tag: 0x94, width: width / 2}, // qInv
		{outer: privateComponent, tag: 0x95, width: width / 2}, // dP
		{outer: privateComponent, tag: 0x96, width: width / 2}, // dQ
		{outer: publicComponent, tag: 0x81, width: width},      // N
		{outer: publicComponent, tag: 0x82, width: 3, exact: []byte{1, 0, 1}},
	}
}

func ecImportFields(parameters []iso7816.TLV, width int) []importField {
	fields := make([]importField, 0, len(parameters)+2)
	for _, parameter := range parameters {
		fields = append(fields, importField{
			outer: publicComponent, tag: byte(parameter.Tag), width: len(parameter.Value), exact: parameter.Value,
		})
	}
	return append(fields,
		importField{outer: publicComponent, tag: 0x86, width: 2*width + 1},
		importField{outer: privateComponent, tag: 0x90, width: width},
	)
}

func keyWriteCommand(cmd apdu.Command) bool {
	if cmd.CLA&^0x10 != 0 || cmd.INS != putDataINS || cmd.P1 != 0x3f || cmd.P2 != 0xff {
		return false
	}
	selector, _, ok := driver.ParseSelector(cmd.Data, 0x5c)
	return ok && len(selector) == 3 && resettableGenerationTag(selectorTag(selector))
}

func writeImportComponent(state *profile.State, session *sessionState, pending *importState, target uint, value []byte, resp driver.Reply) driver.Reply {
	if len(value) < 2 || value[0] != 0x7f {
		return resp
	}
	outer := value[1]
	inner, ok := profile.FixedTLV(value[1:], outer)
	if !ok || len(inner) < 5 || inner[0] != 0x80 || inner[1] != 1 {
		return resp
	}
	algorithm := inner[2]
	fields := importFields[algorithm]
	if len(fields) == 0 {
		// This includes the observed RSA-4096 vendor algorithm 30.
		return resp
	}
	if pending == nil || pending.target != target {
		pending = &importState{target: target, algorithm: algorithm}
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
		if _, err := ecdsa.ParseUncompressedPublicKey(importCurve(algorithm), data); err != nil {
			return resp
		}
	}
	if pending.next+1 < len(fields) {
		next := *pending
		next.parts[next.next] = bytes.Clone(data)
		next.next++
		session.pendingImport = &next
		if (algorithm == piv.AlgECCP256 || algorithm == piv.AlgECCP384) && next.next == len(fields)-2 {
			if slot := primarySlot(target); slot != 0 {
				session.ecReady = ecSetup{slot, algorithm}
			}
		}
		resp.SW = driver.SWOK
		return resp
	}
	key, ok := pending.reconstruct(data)
	if !ok {
		return resp
	}
	if before := state.FusionGeneration[target]; before.PrivatePresent || before.PublicPresent || before.Incomplete {
		resp.SW = driver.SWConditions
		return resp
	}
	der, err := key.MarshalPKCS8()
	if err != nil {
		return resp
	}
	setGenerationObject(state, target, profile.FusionGenerationObject{
		FusionGenerationState: profile.FusionGenerationState{PrivatePresent: true, PublicPresent: true},
		Algorithm:             algorithm,
		PrivateKeyPKCS8:       der,
		Imported:              true,
	})
	resp.SW = driver.SWOK
	return resp
}

func importCurve(algorithm byte) elliptic.Curve {
	if algorithm == piv.AlgECCP256 {
		return elliptic.P256()
	}
	return elliptic.P384()
}

func (pending *importState) reconstruct(final []byte) (cardcrypto.Key, bool) {
	algorithm := importAlgorithm(pending.algorithm)
	parts := pending.parts
	if driver.IsRSAAlgorithm(pending.algorithm) {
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
