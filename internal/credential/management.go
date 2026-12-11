// Package credential carries PIV credential response evidence to adapters.
package credential

type managementResponseError struct {
	status uint16
	err    error
}

func (e *managementResponseError) Error() string { return e.err.Error() }
func (e *managementResponseError) Unwrap() error { return e.err }

// WithManagementResponseStatus records a direct failing response to the
// second GENERAL AUTHENTICATE of management-key authentication.
func WithManagementResponseStatus(sw uint16, err error) error {
	return &managementResponseError{status: sw, err: err}
}

// ManagementResponseStatus reads the status from the immediate error returned
// by the authentication call. A nested witness could belong to an earlier
// call reported as a transport error.
func ManagementResponseStatus(err error) (uint16, bool) {
	if response, ok := err.(*managementResponseError); ok {
		return response.status, true
	}
	return 0, false
}
