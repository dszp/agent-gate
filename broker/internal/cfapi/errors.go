package cfapi

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// APIError is a response Cloudflare refused: a non-2xx status or an envelope
// with success=false. Message is Cloudflare's own text, kept so callers can
// show it to the owner; the minter token is scrubbed from it.
type APIError struct {
	Status  int
	Codes   []int
	Message string
}

func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "cloudflare: HTTP %d", e.Status)
	if len(e.Codes) > 0 {
		b.WriteString(" code")
		if len(e.Codes) > 1 {
			b.WriteString("s")
		}
		for i, c := range e.Codes {
			if i == 0 {
				b.WriteString(" ")
			} else {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, "%d", c)
		}
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	return b.String()
}

// transportError marks a failure before any HTTP status arrived: dial,
// TLS, timeout, or a body that broke mid-read.
type transportError struct{ err error }

func (e *transportError) Error() string { return "cloudflare: request failed: " + e.err.Error() }
func (e *transportError) Unwrap() error { return e.err }

// ipRefusedCodes are the error codes Cloudflare returns when a token's client
// IP condition rejects the caller. Owner probe 4: code 9109 is confirmed on a
// live account, and Cloudflare shares it with a bad or revoked token
// ("Invalid access token"), so the code alone does not identify an IP
// refusal; IPRefused also reads the message.
var ipRefusedCodes = []int{9109}

// ipRefusedMessage is the part of Cloudflare's IP refusal text that a bad
// token's 9109 lacks: "Cannot use the access token from location: <ip>".
const ipRefusedMessage = "from location"

// IPRefusedCodes returns the codes IPRefused matches, for fakes.
func IPRefusedCodes() []int { return append([]int(nil), ipRefusedCodes...) }

// Retryable reports a network error or a 5xx answer. 401, 403 and the rest
// of 4xx will fail the same way again.
func Retryable(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status >= 500
	}
	var te *transportError
	if errors.As(err, &te) {
		return !errors.Is(te.err, context.Canceled)
	}
	return false
}

// IPRefused reports that Cloudflare refused the call because the caller's
// address is outside the token's IP condition: an IP-refusal code and a
// message naming the location. A 9109 without that message is an
// invalid or revoked token.
func IPRefused(err error) bool {
	var ae *APIError
	// Cloudflare reuses the code for "Invalid access token"; only a message
	// naming the location is an IP refusal. The live HTTP status of an IP
	// refusal is unconfirmed, so the status is not checked.
	if !errors.As(err, &ae) || !strings.Contains(strings.ToLower(ae.Message), ipRefusedMessage) {
		return false
	}
	for _, c := range ae.Codes {
		for _, r := range ipRefusedCodes {
			if c == r {
				return true
			}
		}
	}
	return false
}

// Unreachable reports a failure before Cloudflare answered (dial, TLS,
// timeout, a broken body) and returns its cause. The cause never carries the
// bearer: it is a header, not part of any URL or transport error.
func Unreachable(err error) (cause error, ok bool) {
	var te *transportError
	if errors.As(err, &te) {
		return te.err, true
	}
	return nil, false
}
