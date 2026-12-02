package internal

import "github.com/PeculiarVentures/piv-go/iso7816"

// CardWriteMayHaveChanged reports whether a failed write leaves the card's
// state uncertain. A missing response or a status in 63xx or 65xx does not
// establish that the card rejected the write before changing its state.
func CardWriteMayHaveChanged(err error) bool {
	status, known := iso7816.StatusWordFromError(err)
	return !known || status>>8 == 0x63 || status>>8 == 0x65
}
