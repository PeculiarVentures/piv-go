package piv

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/iso7816"
)

// ReadCertificate reads and returns the raw certificate bytes from the given slot.
// It handles the TLV unwrapping of the PIV certificate object.
func (c *Client) ReadCertificate(slot Slot) ([]byte, error) {
	return c.GetCertificate(slot)
}

// ReadPublicKey reads a public key from the slot's standard PIV data object.
func (c *Client) ReadPublicKey(slot Slot) (crypto.PublicKey, error) {
	return c.ReadStoredPublicKey(slot)
}

// PutCertificate writes the slot's standard PIV certificate object. This
// unchecked APDU primitive does not parse certData, compare it with the slot key,
// or preserve vendor-managed public key objects. Use a managed certificate adapter
// for a checked installation.
func (c *Client) PutCertificate(slot Slot, certData []byte) (err error) {
	c, tracker := c.startOperation(OperationPutCertificate)
	defer func() { err = finishOperation(tracker, err) }()

	// Build certificate object: 0x70 = cert, 0x71 = cert info (uncompressed), 0xFE = error detection
	certObj := iso7816.EncodeTLV(0x70, certData)
	certObj = append(certObj, iso7816.EncodeTLV(0x71, []byte{0x00})...)
	certObj = append(certObj, iso7816.EncodeTLV(0xFE, nil)...)

	tag, err := ObjectIDForSlot(slot)
	if err != nil {
		return fmt.Errorf("piv: put certificate slot %s: %w", slot, err)
	}
	dataTLV := iso7816.EncodeTLV(0x53, certObj)
	tracker.SetStage("write")
	c = c.defaultOperationStep(operation.Step{Stage: "write", Role: operation.Target, Object: tag, Slot: byte(slot), Certificate: true})
	if err := c.PutData(tag, dataTLV); err != nil {
		return fmt.Errorf("piv: put certificate slot %s: %w", slot, err)
	}
	tracker.Confirm()
	return nil
}

// DeleteCertificate clears the slot's standard PIV certificate object.
func (c *Client) DeleteCertificate(slot Slot) (err error) {
	c, tracker := c.startOperation(OperationDeleteCertificate)
	defer func() { err = finishOperation(tracker, err) }()

	tag, err := ObjectIDForSlot(slot)
	if err != nil {
		return err
	}
	tracker.SetStage("write")
	c = c.defaultOperationStep(operation.Step{Stage: "write", Role: operation.Target, Object: tag, Slot: byte(slot)})
	if err := c.PutData(tag, iso7816.EncodeTLV(0x53, nil)); err != nil {
		return fmt.Errorf("piv: delete certificate slot %s: %w", slot, err)
	}
	tracker.Confirm()
	return nil
}

// ParseCertificateObject returns the raw tag 0x70 value, which may be compressed.
func ParseCertificateObject(data []byte) ([]byte, error) {
	tlvs, err := parseCertificateObjectFields(data)
	if err != nil {
		return nil, err
	}
	cert := iso7816.FindTag(tlvs, 0x70)
	if cert == nil {
		return nil, fmt.Errorf("piv: certificate tag 0x70 not found")
	}
	return cert.Value, nil
}

// ParseCertificateObjectDER returns the certificate payload with PIV CertInfo
// compression removed. The result can be passed to a DER certificate parser.
// A missing CertInfo is accepted as uncompressed for legacy objects.
func ParseCertificateObjectDER(data []byte) ([]byte, error) {
	tlvs, err := parseCertificateObjectFields(data)
	if err != nil {
		return nil, err
	}
	var cert, info *iso7816.TLV
	for _, field := range tlvs {
		switch field.Tag {
		case 0x70:
			if cert != nil {
				return nil, fmt.Errorf("piv: duplicate certificate tag 0x70")
			}
			cert = field
		case 0x71:
			if info != nil {
				return nil, fmt.Errorf("piv: duplicate CertInfo tag 0x71")
			}
			info = field
		}
	}
	if cert == nil {
		return nil, fmt.Errorf("piv: certificate tag 0x70 not found")
	}
	if info == nil || len(info.Value) == 1 && info.Value[0] == 0x00 {
		return cert.Value, nil
	}
	// NIST SP 800-73 Part 1, Appendix A defines CertInfo 01 as GZIP.
	if len(info.Value) != 1 || info.Value[0] != 0x01 {
		return nil, fmt.Errorf("piv: unsupported certificate CertInfo %X", info.Value)
	}

	compressed, err := gzip.NewReader(bytes.NewReader(cert.Value))
	if err != nil {
		return nil, fmt.Errorf("piv: open GZIP certificate: %w", err)
	}
	defer compressed.Close()
	// Bound decompression independently of device-specific object size limits.
	// Reading one extra byte distinguishes a complete certificate at the limit
	// from a larger stream and still checks the checksum at the limit.
	const maxDecodedCertificateSize = 64 * 1024
	der, err := io.ReadAll(io.LimitReader(compressed, maxDecodedCertificateSize+1))
	if err != nil {
		return nil, fmt.Errorf("piv: decompress GZIP certificate: %w", err)
	}
	if len(der) > maxDecodedCertificateSize {
		return nil, fmt.Errorf("piv: GZIP certificate exceeds %d decompressed bytes", maxDecodedCertificateSize)
	}
	return der, nil
}

func parseCertificateObjectFields(data []byte) ([]*iso7816.TLV, error) {
	outerTLVs, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, fmt.Errorf("piv: parse data object TLV: %w", err)
	}
	dataObj := iso7816.FindTag(outerTLVs, 0x53)
	if dataObj == nil || len(outerTLVs) != 1 {
		return nil, fmt.Errorf("piv: expected one data object tag 0x53")
	}

	tlvs, err := iso7816.ParseAllTLV(dataObj.Value)
	if err != nil {
		return nil, fmt.Errorf("piv: parse certificate TLV: %w", err)
	}
	if iso7816.FindTag(tlvs, 0x81) != nil {
		return nil, fmt.Errorf("piv: library public key object cannot contain a certificate")
	}
	return tlvs, nil
}

// ParsePublicKeyObject extracts a public key from a stored PIV data object.
func ParsePublicKeyObject(data []byte) (crypto.PublicKey, error) {
	return parsePublicKeyObject(data, false, nil)
}

// ParseManagedPublicKeyObject extracts a key from a version-marked piv-go
// standalone object. An empty 0x53 is treated as an absent public key.
func ParseManagedPublicKeyObject(data []byte) (crypto.PublicKey, error) {
	return parsePublicKeyObject(data, true, nil)
}

// ParsePublicKeyObjectWithProvenance also reports whether the object explicitly
// marks the key as recovered from a certificate.
func ParsePublicKeyObjectWithProvenance(data []byte) (key crypto.PublicKey, recovered bool, err error) {
	key, err = parsePublicKeyObject(data, false, &recovered)
	return key, err == nil && recovered, err
}

// ParseManagedPublicKeyObjectWithProvenance reports provenance for a marked
// standalone key. Unmarked or foreign objects are rejected.
func ParseManagedPublicKeyObjectWithProvenance(data []byte) (key crypto.PublicKey, recovered bool, err error) {
	key, err = parsePublicKeyObject(data, true, &recovered)
	return key, err == nil && recovered, err
}

func parsePublicKeyObject(data []byte, requireMarker bool, recovered *bool) (publicKey crypto.PublicKey, parseErr error) {
	defer func() {
		if parseErr != nil && !errors.Is(parseErr, ErrPublicKeyNotFound) {
			parseErr = errors.Join(ErrMalformedPublicObject, parseErr)
		}
	}()

	outerTLVs, err := iso7816.ParseAllTLV(data)
	if err != nil {
		return nil, fmt.Errorf("piv: parse data object TLV: %w", err)
	}
	dataObj := iso7816.FindTag(outerTLVs, 0x53)
	if dataObj == nil || len(outerTLVs) != 1 {
		return nil, fmt.Errorf("piv: expected one data object tag 0x53")
	}

	templateTLVs, err := iso7816.ParseAllTLV(dataObj.Value)
	if err != nil {
		return nil, fmt.Errorf("piv: parse public key object: %w", err)
	}
	if len(templateTLVs) == 0 {
		return nil, ErrPublicKeyNotFound
	}
	marker := iso7816.FindTag(templateTLVs, 0x81)
	managed := requireMarker || marker != nil
	certificateDerived := false
	if managed {
		if marker == nil {
			return nil, fmt.Errorf("piv: missing library public key object version")
		}
		switch string(marker.Value) {
		case managedPublicKeyObjectMarker:
		case recoveredPublicKeyObjectMarker:
			certificateDerived = true
		default:
			return nil, fmt.Errorf("piv: unsupported library public key object version")
		}
	}
	recoveryMarker := iso7816.FindTag(templateTLVs, 0x82)
	if recoveryMarker != nil {
		info := iso7816.FindTag(templateTLVs, 0x71)
		edc := iso7816.FindTag(templateTLVs, 0xFE)
		marker := recoveryMarker.Value
		if managed || len(marker) != len(recoveredPublicKeyObjectMarker)+1 ||
			string(marker[:len(recoveredPublicKeyObjectMarker)]) != recoveredPublicKeyObjectMarker ||
			len(templateTLVs) != 4 || iso7816.FindTag(templateTLVs, 0x7F49) == nil ||
			info == nil || len(info.Value) != 1 || info.Value[0] != 0 ||
			edc == nil || len(edc.Value) != 0 {
			return nil, fmt.Errorf("piv: invalid recovered public key template object")
		}
		certificateDerived = true
	}
	if recovered != nil {
		*recovered = certificateDerived
	}
	seen := map[uint]bool{}
	for _, field := range templateTLVs {
		if seen[field.Tag] {
			return nil, fmt.Errorf("piv: duplicate public object tag %X", field.Tag)
		}
		seen[field.Tag] = true
		switch field.Tag {
		case 0x7F49, 0x80, 0x81, 0x82:
		case 0x70, 0x71, 0x72, 0xFE:
			if managed {
				return nil, fmt.Errorf("piv: unexpected library public key object tag %X", field.Tag)
			}
		default:
			return nil, fmt.Errorf("piv: unexpected public object tag %X", field.Tag)
		}
	}
	keyTLV := iso7816.FindTag(templateTLVs, 0x7F49)
	algorithm := iso7816.FindTag(templateTLVs, 0x80)
	if managed && (keyTLV == nil || algorithm == nil) {
		return nil, fmt.Errorf("piv: incomplete library public key object")
	}
	if keyTLV == nil {
		if algorithm != nil {
			return nil, fmt.Errorf("piv: public object algorithm without a public key template")
		}
		return nil, ErrPublicKeyNotFound
	}

	innerTLVs, err := iso7816.ParseAllTLV(keyTLV.Value)
	if err != nil {
		return nil, fmt.Errorf("piv: parse public key template: %w", err)
	}

	seenInner := map[uint]bool{}
	for _, field := range innerTLVs {
		if seenInner[field.Tag] {
			return nil, fmt.Errorf("piv: duplicate public key field %X", field.Tag)
		}
		seenInner[field.Tag] = true
	}
	if (seenInner[0x86] || seenInner[0x87] || seenInner[0x88]) && len(innerTLVs) != 1 {
		return nil, fmt.Errorf("piv: ambiguous public key template")
	}
	var algorithmValue []byte
	if algorithm != nil {
		if len(algorithm.Value) != 1 {
			return nil, fmt.Errorf("piv: invalid public object algorithm")
		}
		algorithmValue = algorithm.Value
	} else if recoveryMarker != nil {
		algorithmValue = recoveryMarker.Value[len(recoveredPublicKeyObjectMarker):]
	}
	if len(algorithmValue) != 0 {
		if _, isRSA := rsaModulusLength(algorithmValue[0]); isRSA {
			return parseStoredRSAPublicKey(innerTLVs, algorithmValue[0])
		}
		return parseGeneratedPublicKey(algorithmValue[0], iso7816.EncodeTLV(0x7F49, keyTLV.Value))
	}

	if pointTLV := iso7816.FindTag(innerTLVs, 0x86); pointTLV != nil {
		switch len(pointTLV.Value) {
		case 65:
			return parseECDSAPublicKey(elliptic.P256(), innerTLVs)
		case 97:
			return parseECDSAPublicKey(elliptic.P384(), innerTLVs)
		case 32:
			// Ed25519 and X25519 share tag 0x86 with a 32-byte raw
			// key and cannot be told apart without algorithm
			// context, so the opaque key carries Algorithm zero
			// until the caller (for example slot metadata) fills
			// it in.
			return &OpaquePublicKey{Raw: append([]byte(nil), pointTLV.Value...)}, nil
		default:
			return nil, &UnsupportedPublicKeyError{Tag: 0x86, Length: len(pointTLV.Value), Detail: fmt.Sprintf("unsupported EC point length %d", len(pointTLV.Value))}
		}
	}

	// YubiKey 6 post-quantum keys: tag 0x87 carries ML-DSA public keys
	// and tag 0x88 carries ML-KEM public keys. The variant is inferred
	// from the value length; anything else is a typed error, not a panic.
	for _, tag := range []uint{0x87, 0x88} {
		if keyTLV := iso7816.FindTag(innerTLVs, tag); keyTLV != nil {
			algorithm, ok := inferOpaqueAlgorithm(tag, len(keyTLV.Value))
			if !ok {
				return nil, &UnsupportedPublicKeyError{Tag: tag, Length: len(keyTLV.Value), Detail: fmt.Sprintf("unsupported key length %d for tag 0x%X", len(keyTLV.Value), tag)}
			}
			return &OpaquePublicKey{Algorithm: algorithm, Raw: append([]byte(nil), keyTLV.Value...)}, nil
		}
	}

	if !seenInner[0x81] || !seenInner[0x82] {
		return nil, &UnsupportedPublicKeyError{Tag: 0x7F49, Length: len(keyTLV.Value), Detail: "unsupported public key encoding"}
	}
	return parseStoredRSAPublicKey(innerTLVs, 0)
}

func parseStoredRSAPublicKey(fields []*iso7816.TLV, algorithm byte) (crypto.PublicKey, error) {
	modulusTLV := iso7816.FindTag(fields, 0x81)
	exponentTLV := iso7816.FindTag(fields, 0x82)
	if modulusTLV == nil || exponentTLV == nil || len(fields) != 2 {
		return nil, fmt.Errorf("piv: invalid RSA public key fields")
	}
	exponent := new(big.Int).SetBytes(exponentTLV.Value)
	modulus := new(big.Int).SetBytes(modulusTLV.Value)
	if !exponent.IsInt64() || exponent.Int64() < 3 || exponent.Bit(0) == 0 || int64(int(exponent.Int64())) != exponent.Int64() || modulus.Sign() == 0 {
		return nil, fmt.Errorf("piv: invalid RSA public key")
	}
	key := &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}
	if length, ok := rsaModulusLength(algorithm); ok && key.Size() != length {
		return nil, fmt.Errorf("piv: RSA public key size does not match algorithm %02X", algorithm)
	}
	return key, nil
}

// ReadStoredPublicKey reads a public key from the slot's data object.
func (c *Client) ReadStoredPublicKey(slot Slot) (crypto.PublicKey, error) {
	tag, err := ObjectIDForSlot(slot)
	if err != nil {
		return nil, err
	}
	data, err := c.GetData(tag)
	if err != nil {
		return nil, fmt.Errorf("piv: get public key from slot %s: %w", slot, err)
	}
	return ParsePublicKeyObject(data)
}

// PutData writes a TLV payload to the specified PIV or vendor-specific object tag.
// It holds one connection reservation across all fragments of the write.
func (c *Client) PutData(tag uint, value []byte) (err error) {
	c, tracker := c.startOperation(OperationPutData)
	defer func() { err = finishOperation(tracker, err) }()

	tracker.SetStage("write")
	c = c.defaultOperationStep(operation.Step{Stage: "write", Role: operation.Target, Object: tag})
	if err := c.putData(tag, value); err != nil {
		return err
	}
	tracker.Confirm()
	return nil
}

func (c *Client) putData(tag uint, value []byte) error {
	tagTLV := iso7816.EncodeTLV(0x5C, iso7816.EncodeTag(tag))
	data := append(tagTLV, value...)
	release, err := c.acquireExchange()
	if err != nil {
		return &commandExecutionError{err: err}
	}
	defer release()

	if len(data) <= 0xFF {
		return c.putDataChunk(0x00, data, true)
	}

	const maxChunkSize = 216
	offset := 0
	for len(data)-offset > maxChunkSize {
		if err := c.putDataChunk(0x10, data[offset:offset+maxChunkSize], false); err != nil {
			return c.commandChainError(err, offset != 0)
		}
		offset += maxChunkSize
	}
	return c.commandChainError(c.putDataChunk(0x00, data[offset:], true), true)
}

func (c *Client) putDataChunk(cla byte, data []byte, final bool) error {
	cmd := &iso7816.Command{
		Cla:  cla,
		Ins:  0xDB, // PUT DATA
		P1:   0x3F,
		P2:   0xFF,
		Data: data,
		Le:   -1,
	}
	if final {
		cmd.Le = 256
	}

	_, err := checkedCommandResponse(c.exchangeWithInitialStatus(cmd))
	return err
}
