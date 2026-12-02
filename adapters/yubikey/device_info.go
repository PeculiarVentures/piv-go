package yubikey

import (
	"errors"
	"fmt"

	"github.com/PeculiarVentures/piv-go/iso7816"
	"github.com/PeculiarVentures/piv-go/piv"
)

var managementAID = []byte{0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}

const (
	insGetDeviceInformation = 0x1D
	deviceTagFormFactor     = 0x04
	deviceTagMoreData       = 0x10
	deviceTagFIPSCapable    = 0x14
	deviceTagFIPSApproved   = 0x15
	deviceFormFactorFIPS    = 0x80
	deviceFIPSPIVBit        = 0x02
)

// readPIVFIPSIdentity reads device information over CCID and reselects PIV
// before any follow-up APDU. Firmware 5.4+ encodes FIPS in the form factor.
// The PIV bit in either FIPS capability mask also identifies the variant.
func readPIVFIPSIdentity(client *piv.Client) (fips bool, err error) {
	defer func() {
		if restoreErr := client.Select(); restoreErr != nil {
			fips = false
			err = errors.Join(err, fmt.Errorf("%w: %w", ErrPIVRestore, restoreErr))
		}
	}()
	selected, err := client.Execute(&iso7816.Command{
		Cla: 0x00, Ins: 0xA4, P1: 0x04, P2: 0x00, Data: managementAID, Le: 256,
	})
	if err == nil {
		err = selected.Err()
	}
	if err != nil {
		return false, fmt.Errorf("select YubiKey management applet: %w", err)
	}
	return readDeviceInformationFIPS(client)
}

func readDeviceInformationFIPS(client *piv.Client) (bool, error) {
	var identified, fips bool
	seen := make(map[uint]bool)
	for page := 0; page <= 0xFF; page++ {
		res, err := client.Execute(&iso7816.Command{Cla: 0x00, Ins: insGetDeviceInformation, P1: byte(page), Le: -1})
		if err == nil {
			err = res.Err()
		}
		if err != nil {
			return false, fmt.Errorf("read YubiKey device information page %d: %w", page, err)
		}
		data := res.Data
		if len(data) == 0 || int(data[0]) != len(data)-1 {
			return false, fmt.Errorf("yubikey: invalid device information frame length")
		}
		tlvs, err := iso7816.ParseAllTLV(data[1:])
		if err != nil {
			return false, fmt.Errorf("yubikey: parse device information: %w", err)
		}
		var paginated, moreData bool
		for _, tlv := range tlvs {
			switch tlv.Tag {
			case deviceTagMoreData:
				if paginated || len(tlv.Value) != 1 || tlv.Value[0] > 1 {
					return false, fmt.Errorf("yubikey: invalid device information pagination")
				}
				paginated, moreData = true, tlv.Value[0] != 0
			case deviceTagFormFactor, deviceTagFIPSCapable, deviceTagFIPSApproved:
				if seen[tlv.Tag] {
					return false, fmt.Errorf("yubikey: duplicate device information identity tag 0x%02X", tlv.Tag)
				}
				seen[tlv.Tag] = true
				if tlv.Tag == deviceTagFormFactor {
					if len(tlv.Value) != 1 {
						return false, fmt.Errorf("yubikey: invalid device information form factor")
					}
					value := tlv.Value[0]
					formFactor := value & 0x0F
					identified = identified || formFactor >= 1 && formFactor <= 7
					fips = fips || value&deviceFormFactorFIPS != 0
				} else {
					if len(tlv.Value) == 0 {
						return false, fmt.Errorf("yubikey: invalid device information FIPS mask")
					}
					identified = identified || tlv.Tag == deviceTagFIPSCapable
					// The bit mask is encoded most significant byte first.
					fips = fips || tlv.Value[len(tlv.Value)-1]&deviceFIPSPIVBit != 0
				}
			}
		}
		if !moreData {
			if fips || identified {
				return fips, nil
			}
			return false, fmt.Errorf("yubikey: device information did not identify the PIV FIPS variant")
		}
	}
	return false, fmt.Errorf("yubikey: device information pagination exceeded 256 pages")
}
