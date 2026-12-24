package safenet

import (
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

// SerialNumber returns the vendor-specific hardware serial number for SafeNet.
func (a *Adapter) SerialNumber(session *adapters.Session) ([]byte, error) {
	return readSerialNumber(session.Client, false)
}

// SerialNumberIfAvailable reads an attested hardware serial for matching card
// connections. A direct missing or unsupported response returns no serial.
func (a *Adapter) SerialNumberIfAvailable(session *adapters.Session) ([]byte, error) {
	client := operationbridge.WithOperation(session.Client, operation.NewSensitive("match SafeNet serial"))
	return readSerialNumber(client, true)
}

func readSerialNumber(client *piv.Client, forMatching bool) ([]byte, error) {
	selectResponse, err := executeSerialCommand(client, &iso7816.Command{Cla: 0x02, Ins: 0xA4, P1: 0x04, P2: 0x00, Le: -1}, forMatching)
	if err != nil {
		return nil, fmt.Errorf("safenet: select vendor application: %w", err)
	}
	if selectResponse == nil {
		return nil, nil
	}

	resp, err := executeSerialCommand(client, &iso7816.Command{Cla: 0x82, Ins: 0xCA, P1: 0x01, P2: 0x04, Le: 0x00}, forMatching)
	if err != nil {
		return nil, fmt.Errorf("safenet: read serial number: %w", err)
	}
	if resp == nil {
		return nil, nil
	}

	if len(resp.Data) < 3 {
		return nil, fmt.Errorf("safenet: serial number response too short")
	}
	length := int(resp.Data[2])
	if len(resp.Data) < 3+length || forMatching && len(resp.Data) != 3+length {
		return nil, fmt.Errorf("safenet: serial number response length mismatch: expected %d, got %d", length, len(resp.Data)-3)
	}
	if forMatching && (resp.Data[0] != 0x01 || resp.Data[1] != 0x04) {
		return nil, fmt.Errorf("safenet: unexpected serial number response header")
	}
	return resp.Data[3 : 3+length], nil
}

func executeSerialCommand(client *piv.Client, command *iso7816.Command, forMatching bool) (*iso7816.Response, error) {
	var proof *operation.Command
	if forMatching {
		client, proof = operationbridge.WithCommandEvidence(client, operation.Step{Role: operation.Read})
	}
	response, err := client.Execute(command)
	if err != nil {
		return nil, err
	}
	if err := response.Err(); err != nil {
		if forMatching && len(response.Data) == 0 {
			if direct, ok := proof.DirectResponse(); ok && serialUnavailable(command.Ins, direct.Status) {
				return nil, nil
			}
		}
		return nil, err
	}
	if forMatching && !proof.SuccessfulResponse() {
		return nil, fmt.Errorf("safenet: serial command response is unverified")
	}
	return response, nil
}

func serialUnavailable(ins byte, status uint16) bool {
	switch status {
	case iso7816.SwFileNotFound, iso7816.SwReferencedDataNotFound, iso7816.SwInsNotSupported, iso7816.SwClaNotSupported:
		return true
	case iso7816.SwLogicalChannelNotSupported:
		return ins == 0xA4
	default:
		return false
	}
}
