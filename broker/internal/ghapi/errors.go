package ghapi

import "fmt"

// APIError is a non-2xx answer from GitHub. Message is GitHub's own text,
// kept so callers can show it to the owner; the bearer is scrubbed from it.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("github: HTTP %d", e.Status)
	}
	return fmt.Sprintf("github: HTTP %d: %s", e.Status, e.Message)
}

// transportError marks a failure before any HTTP status arrived: dial,
// TLS, timeout, or a body that broke mid-read.
type transportError struct{ err error }

func (e *transportError) Error() string { return "github: request failed: " + e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }
