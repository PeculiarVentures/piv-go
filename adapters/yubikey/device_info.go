package yubikey

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/adapters"
	"github.com/PeculiarVentures/piv-go/internal/operation"
	"github.com/PeculiarVentures/piv-go/internal/operationbridge"
	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var managementAID = []byte{0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}

const insGetDeviceInformation = 0x1D

// ErrDeviceInfoUnavailable means the PIV connection has no qualified path to
// Management device information. No applet selection was attempted.
var ErrDeviceInfoUnavailable = errors.New("yubikey: device information unavailable from PIV")

// ReadDeviceInfo reads Management device information from a live connection
// with PIV already selected. It reserves the connection for the entire read
// and restore. The switch requires a direct PIV GET VERSION response of
// 04 02 08 and status 9000. Open Secure Messaging and other versions return
// ErrDeviceInfoUnavailable before any applet selection. This gate was
// tested on an ordinary YubiKey 4 with physical firmware and PIV version
// 4.2.8 over USB CCID on basic channel 0. The gate observes the applet
// response alone. DeviceInfo reports hardware facts from Management.
//
// A Management SELECT attempt is followed by a PIV SELECT before End. The
// switch can clear existing PIN and management-key authentication, even on
// failure. After ErrPIVRestore or a transaction end error, discard the
// connection before starting more work. This method presents no credential and
// makes no persistent changes.
func (a *Adapter) ReadDeviceInfo(ctx context.Context, session *adapters.Session) (DeviceInfo, error) {
	if err := requireSessionClient(session); err != nil {
		return DeviceInfo{}, err
	}
	var info DeviceInfo
	var attemptedManagementSelect bool
	err := session.Client.WithTransaction(ctx, func(client *piv.Client) error {
		secure, err := client.SecureMessagingActive()
		if err != nil {
			return err
		}
		if secure {
			return fmt.Errorf("%w: PIV Secure Messaging is active", ErrDeviceInfoUnavailable)
		}
		version, err := readQualifiedPIVVersion(ctx, client)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		attemptedManagementSelect = true
		return withManagementApplet(ctx, client, func(selected []byte) error {
			info, err = readDeviceInformation(ctx, client, selected, false)
			info.PIVVersion = formatDeviceVersion(version)
			return err
		})
	})
	if attemptedManagementSelect {
		err = withPIVRestoreContext(ctx, err)
	}
	if err != nil {
		return DeviceInfo{}, err
	}
	return info, nil
}

// readQualifiedPIVVersion checks the physically verified version used by the
// Management switch and credential refusal rules. Both callers check that
// the current reservation is unprotected before sending this command.
func readQualifiedPIVVersion(ctx context.Context, client *piv.Client) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	probe, proof := operationbridge.WithCommandEvidence(client, operation.Step{Role: operation.Read})
	version, err := probe.ExecuteSingle(&iso7816.Command{Ins: yubiKeyInsGetVersion, Le: -1})
	if err != nil {
		// A wrapped parse diagnostic may belong to a transport failure.
		if _, malformed := err.(*iso7816.ResponseTooShortError); malformed {
			return nil, fmt.Errorf("%w: PIV GET VERSION: %w", ErrDeviceInfoUnavailable, err)
		}
		return nil, fmt.Errorf("read YubiKey PIV version for device information: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if version.HasMoreData() {
		return nil, fmt.Errorf("%w: PIV GET VERSION requires a continuation", ErrDeviceInfoUnavailable)
	}
	direct, attested := proof.DirectResponse()
	if !attested || direct.Header != [4]byte{0, yubiKeyInsGetVersion, 0, 0} {
		return nil, errors.Join(fmt.Errorf("%w: PIV GET VERSION response is unproven", ErrDeviceInfoUnavailable), version.Err())
	}
	if err := version.Err(); err != nil {
		switch direct.Status {
		case iso7816.SwInsNotSupported, iso7816.SwClaNotSupported, 0x6A81: // Function not supported.
			return nil, fmt.Errorf("%w: PIV GET VERSION: %w", ErrDeviceInfoUnavailable, err)
		}
		return nil, fmt.Errorf("read YubiKey PIV version for device information: %w", err)
	}
	if !bytes.Equal(version.Data, []byte{4, 2, 8}) {
		return nil, fmt.Errorf("%w: unqualified PIV GET VERSION response %X", ErrDeviceInfoUnavailable, version.Data)
	}
	return version.Data, nil
}

func withManagementApplet(ctx context.Context, client *piv.Client, read func([]byte) error) (err error) {
	// Even a failed SELECT may have switched the applet. Keep restoration
	// within the same transaction and use only its original transport.
	defer func() {
		if restoreErr := client.Select(); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("%w: %w", ErrPIVRestore, restoreErr))
		}
		err = withPIVRestoreContext(ctx, err)
	}()
	selection := operationbridge.WithOperationStep(client, operation.Step{Role: operation.Select})
	selected, err := selection.Execute(&iso7816.Command{
		Cla: 0x00, Ins: 0xA4, P1: 0x04, P2: 0x00, Data: managementAID, Le: 256,
	})
	if err == nil {
		err = selected.Err()
	}
	if err != nil {
		return fmt.Errorf("select YubiKey management applet: %w", err)
	}
	return read(selected.Data)
}

func withPIVRestoreContext(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		if !errors.Is(err, ctxErr) {
			err = errors.Join(err, ctxErr)
		}
		if !errors.Is(err, ErrPIVRestore) {
			err = errors.Join(err, ErrPIVRestore)
		}
	}
	return err
}

// readPIVFIPSIdentity uses the caller's transaction and its existing firmware
// applicability rules. A FIPS assertion can come from the form factor or the
// PIV bit in either FIPS mask. Disproving it requires known capability data.
func readPIVFIPSIdentity(client *piv.Client) (bool, error) {
	ctx := context.Background()
	var fips bool
	err := withManagementApplet(ctx, client, func(selected []byte) error {
		info, err := readDeviceInformation(ctx, client, selected, true)
		if err != nil {
			return err
		}
		fips, err = info.pivFIPSIdentity()
		return err
	})
	return fips && err == nil, err
}

func readDeviceInformation(ctx context.Context, client *piv.Client, selected []byte, strictIdentity bool) (DeviceInfo, error) {
	decoder := newDeviceInfoDecoder()
	for page := 0; page <= 0xFF; page++ {
		if err := ctx.Err(); err != nil {
			return DeviceInfo{}, err
		}
		read := operationbridge.WithOperationStep(client, operation.Step{Role: operation.Read})
		res, err := read.Execute(&iso7816.Command{Cla: 0x00, Ins: insGetDeviceInformation, P1: byte(page), Le: -1})
		if err == nil {
			err = res.Err()
		}
		if err != nil {
			return DeviceInfo{}, fmt.Errorf("read YubiKey device information page %d: %w", page, err)
		}
		data := res.Data
		if len(data) == 0 || int(data[0]) != len(data)-1 {
			return DeviceInfo{}, fmt.Errorf("yubikey: invalid device information frame length")
		}
		tlvs, err := parseDeviceInfoPage(data[1:])
		if err != nil {
			return DeviceInfo{}, err
		}
		var paginated, moreData bool
		for _, tlv := range tlvs {
			if tlv.Tag == deviceTagMoreData {
				if paginated || len(tlv.Value) != 1 || tlv.Value[0] > 1 {
					return DeviceInfo{}, fmt.Errorf("yubikey: invalid device information pagination")
				}
				paginated, moreData = true, tlv.Value[0] != 0
				continue
			}
			if err := decoder.add(tlv); err != nil && strictIdentity && isDeviceFIPSIdentityTag(tlv.Tag) {
				return DeviceInfo{}, err
			}
		}
		if !moreData {
			return decoder.info(selected), nil
		}
	}
	return DeviceInfo{}, fmt.Errorf("yubikey: device information pagination exceeded 256 pages")
}
