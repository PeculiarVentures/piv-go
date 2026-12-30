package sim

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var specAlgorithms = map[string]byte{
	"p256": piv.AlgECCP256, "p384": piv.AlgECCP384,
	"rsa1024": piv.AlgRSA1024, "rsa2048": piv.AlgRSA2048,
	"rsa3072": piv.AlgRSA3072, "rsa4096": piv.AlgRSA4096,
	"ed25519": piv.AlgEd25519, "x25519": piv.AlgX25519,
}

var specAttestationAlgorithms = map[string]byte{
	"rsa2048": piv.AlgRSA2048, "p256": piv.AlgECCP256, "p384": piv.AlgECCP384,
	"mldsa87": piv.AlgMLDSA87,
}

// ParseAttestationAlgorithm resolves a supported synthetic issuer name.
// The supported names are rsa2048, p256, p384, and mldsa87.
func ParseAttestationAlgorithm(name string) (byte, error) {
	algorithm := specAttestationAlgorithms[name]
	if algorithm == 0 {
		return 0, errors.New("sim: unknown attestation algorithm (supported: rsa2048, p256, p384, mldsa87)")
	}
	return algorithm, nil
}

type specJSON struct {
	Model                string              `json:"model"`
	Serial               uint32              `json:"serial,omitempty"`
	AttestationAlgorithm string              `json:"attestationAlgorithm,omitempty"`
	Slots                map[string]slotJSON `json:"slots,omitempty"`
	Objects              map[string]string   `json:"objects,omitempty"`
	Retries              *retriesJSON        `json:"retries,omitempty"`
}

type slotJSON struct {
	Key                  string `json:"key,omitempty"`
	Certificate          string `json:"certificate,omitempty"`
	SyntheticCertificate bool   `json:"syntheticCertificate,omitempty"`
}

type retriesJSON struct {
	PIN *Retry `json:"pin,omitempty"`
	PUK *Retry `json:"puk,omitempty"`
	MGM *Retry `json:"mgm,omitempty"`
}

// MarshalJSON encodes a card specification using hex references and payloads.
func (s Spec) MarshalJSON() ([]byte, error) {
	wire := specJSON{Model: s.Model, Serial: s.Serial}
	if s.AttestationAlgorithm != 0 {
		for name, algorithm := range specAttestationAlgorithms {
			if algorithm == s.AttestationAlgorithm {
				wire.AttestationAlgorithm = name
				break
			}
		}
		if wire.AttestationAlgorithm == "" {
			return nil, fmt.Errorf("sim: unknown attestation algorithm %02X", s.AttestationAlgorithm)
		}
	}
	if len(s.Slots) != 0 {
		wire.Slots = make(map[string]slotJSON, len(s.Slots))
	}
	for reference, slot := range s.Slots {
		if slot.empty() {
			return nil, fmt.Errorf("sim: slot %02x must specify a key or certificate", byte(reference))
		}
		var name string
		if slot.Key != 0 {
			for candidate, id := range specAlgorithms {
				if slot.Key == id {
					name = candidate
					break
				}
			}
			if name == "" {
				return nil, fmt.Errorf("sim: unknown slot key algorithm %02X", slot.Key)
			}
		}
		wire.Slots[fmt.Sprintf("%02x", byte(reference))] = slotJSON{
			Key: name, Certificate: hex.EncodeToString(slot.Certificate),
			SyntheticCertificate: slot.SyntheticCertificate,
		}
	}
	if len(s.Objects) != 0 {
		wire.Objects = make(map[string]string, len(s.Objects))
	}
	for id, value := range s.Objects {
		if id > 0xffffffff {
			return nil, fmt.Errorf("sim: object ID %X exceeds four bytes", id)
		}
		wire.Objects[hex.EncodeToString(iso7816.EncodeTag(id))] = hex.EncodeToString(value)
	}
	if s.Retries != (Retries{}) {
		retries := retriesJSON(s.Retries)
		wire.Retries = &retries
	}
	return json.Marshal(wire)
}

// UnmarshalJSON decodes a card specification without accepting credentials,
// unknown fields, null values, or duplicate references.
func (s *Spec) UnmarshalJSON(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("sim: specification must use UTF-8 JSON")
	}
	var spec Spec
	err := readSpecJSON(data, "specification", func(name string, raw json.RawMessage) error {
		switch name {
		case "model":
			return decodeSpecValue(raw, "model", &spec.Model)
		case "serial":
			return decodeSpecValue(raw, "serial", &spec.Serial)
		case "attestationAlgorithm":
			var name string
			if err := decodeSpecValue(raw, "attestation algorithm", &name); err != nil {
				return err
			}
			algorithm, err := ParseAttestationAlgorithm(name)
			spec.AttestationAlgorithm = algorithm
			return err
		case "slots":
			return decodeSlots(raw, &spec)
		case "objects":
			return decodeObjects(raw, &spec)
		case "retries":
			return decodeRetries(raw, &spec.Retries)
		default:
			return errors.New("sim: unknown specification field")
		}
	})
	if err != nil {
		return err
	}
	if spec.Model == "" {
		return errors.New("sim: specification requires a model")
	}
	*s = spec
	return nil
}

func decodeSlots(data []byte, spec *Spec) error {
	spec.Slots = make(map[piv.Slot]Slot)
	return readSpecJSON(data, "slots", func(name string, raw json.RawMessage) error {
		ref, err := strconv.ParseUint(name, 16, 8)
		if err != nil || len(name) != 2 {
			return errors.New("sim: slot references must be two hex digits")
		}
		if _, exists := spec.Slots[piv.Slot(ref)]; exists {
			return errors.New("sim: duplicate slot reference in specification")
		}
		var slot Slot
		err = readSpecJSON(raw, "slot", func(field string, value json.RawMessage) error {
			switch field {
			case "key":
				var algorithm string
				if err := decodeSpecValue(value, "slot key algorithm", &algorithm); err != nil {
					return err
				}
				slot.Key = specAlgorithms[algorithm]
				if slot.Key == 0 {
					return errors.New("sim: unknown slot key algorithm")
				}
			case "certificate":
				der, err := decodeSpecHex(value, "certificate")
				if err != nil {
					return err
				}
				if len(der) == 0 {
					return errors.New("sim: certificate must contain DER in hexadecimal")
				}
				slot.Certificate = der
			case "syntheticCertificate":
				return decodeSpecValue(value, "syntheticCertificate", &slot.SyntheticCertificate)
			default:
				return errors.New("sim: unknown slot field")
			}
			return nil
		})
		if err != nil {
			return err
		}
		if slot.empty() {
			return fmt.Errorf("sim: slot %02x must specify a key or certificate", ref)
		}
		spec.Slots[piv.Slot(ref)] = slot
		return nil
	})
}

func decodeObjects(data []byte, spec *Spec) error {
	spec.Objects = make(map[uint][]byte)
	return readSpecJSON(data, "objects", func(name string, raw json.RawMessage) error {
		id, err := strconv.ParseUint(name, 16, 32)
		if err != nil || len(name) != 2*len(iso7816.EncodeTag(uint(id))) {
			return errors.New("sim: object IDs must be hex byte strings of one to four bytes")
		}
		if _, exists := spec.Objects[uint(id)]; exists {
			return errors.New("sim: duplicate object ID in specification")
		}
		value, err := decodeSpecHex(raw, "object value")
		if err == nil {
			spec.Objects[uint(id)] = value
		}
		return err
	})
}

func decodeRetries(data []byte, retries *Retries) error {
	return readSpecJSON(data, "retries", func(name string, raw json.RawMessage) error {
		retry := new(Retry)
		switch name {
		case "pin":
			retries.PIN = retry
		case "puk":
			retries.PUK = retry
		case "mgm":
			retries.MGM = retry
		default:
			return errors.New("sim: unknown retry counter")
		}
		var hasLeft bool
		err := readSpecJSON(raw, "retry counter", func(field string, value json.RawMessage) error {
			switch field {
			case "max":
				return decodeSpecValue(value, "retry max", &retry.Max)
			case "left":
				hasLeft = true
				return decodeSpecValue(value, "retry left", &retry.Left)
			default:
				return errors.New("sim: unknown retry setting")
			}
		})
		if err != nil {
			return err
		}
		if !hasLeft {
			return fmt.Errorf("sim: %s retry counter requires left", name)
		}
		return nil
	})
}

func decodeSpecValue(data []byte, field string, value any) error {
	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("sim: invalid %s in specification", field)
	}
	return nil
}

func decodeSpecHex(data []byte, field string) ([]byte, error) {
	var hexString string
	if err := decodeSpecValue(data, field, &hexString); err != nil {
		return nil, err
	}
	value, err := hex.DecodeString(hexString)
	if err != nil {
		return nil, fmt.Errorf("sim: %s must contain hex bytes", field)
	}
	if len(value) == 0 {
		return nil, nil
	}
	return value, nil
}

// Iterate exact field names without silently folding aliases or duplicates.
func readSpecJSON(data []byte, field string, visit func(string, json.RawMessage) error) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return fmt.Errorf("sim: %s must be a JSON object", field)
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok {
			return fmt.Errorf("sim: invalid field name in %s", field)
		}
		if seen[name] {
			return fmt.Errorf("sim: duplicate field in %s", field)
		}
		seen[name] = true

		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil || bytes.Equal(raw, []byte("null")) {
			return fmt.Errorf("sim: invalid field value in %s", field)
		}
		if err := visit(name, raw); err != nil {
			return err
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return fmt.Errorf("sim: invalid %s JSON object", field)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("sim: unexpected data after %s", field)
	}
	return nil
}
