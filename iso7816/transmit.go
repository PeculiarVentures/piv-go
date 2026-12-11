package iso7816

import "errors"

// ErrNotTransmitted indicates that a transport rejected a specific APDU frame
// before calling its lower transport. A transport may return it together with
// the cause of the rejection. Check it on the frame's exchange error. It says
// nothing about earlier frames in a command chain or operation.
var ErrNotTransmitted = errors.New("iso7816: APDU frame not transmitted")
