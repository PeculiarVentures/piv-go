package adapters

import "fmt"

// CertificateReplacementOutcome reports the certificate object's observed
// state after a failed replacement.
type CertificateReplacementOutcome string

const (
	// CertificatePreviousPreserved means the original object remained on the card.
	CertificatePreviousPreserved CertificateReplacementOutcome = "previous certificate preserved"
	// CertificatePreviousRestored means recovery wrote and verified the original object.
	CertificatePreviousRestored CertificateReplacementOutcome = "previous certificate restored"
	// CertificateReplacementAbsent means the certificate object is empty or missing.
	CertificateReplacementAbsent CertificateReplacementOutcome = "certificate absent"
	// CertificateReplacementUnknown means the previous object could not be verified
	// and the certificate object could not be confirmed empty.
	CertificateReplacementUnknown CertificateReplacementOutcome = "certificate state unknown"
)

// CertificateReplacementError describes the outcome of a failed certificate
// replacement. Err is the original write failure. RecoveryError, when set,
// describes a separate failure during readback or restoration.
// A restoration command error can accompany CertificatePreviousRestored when
// readback verified the original object.
type CertificateReplacementError struct {
	Outcome       CertificateReplacementOutcome
	Err           error
	RecoveryError error
}

func (e *CertificateReplacementError) Error() string {
	if e.RecoveryError == nil {
		return fmt.Sprintf("%v (%s)", e.Err, e.Outcome)
	}
	if e.Outcome == CertificatePreviousRestored {
		return fmt.Sprintf("%v (%s and verified by readback after %v)", e.Err, e.Outcome, e.RecoveryError)
	}
	return fmt.Sprintf("%v (%s; recovery: %v)", e.Err, e.Outcome, e.RecoveryError)
}

func (e *CertificateReplacementError) Unwrap() error { return e.Err }
