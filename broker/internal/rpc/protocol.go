// Package rpc is opgate's socket protocol: the request and response types,
// the exit-code table shared by server and client, and the daemon-side
// connection loop.
//
// One connection carries one exchange. The client sends, in order:
//  1. a leading message: "F" with the manifest fd attached (peer.SendFD), or
//     "N" with no fd (peer.SendNoFD);
//  2. one JSON Req line (at most 64 KiB);
//
// and the server answers with one JSON Resp line, then closes.
package rpc

import (
	"time"

	"github.com/dszp/agent-gate/broker/internal/grants"
)

// Req is a client request. Secrets travel only in the response; Env holds
// op:// references to resolve, never values.
type Req struct {
	Op            string
	Args          []string
	ProjectLabel  string
	CwdLabel      string
	Reason        string
	Account       string
	Wait          time.Duration
	Once          bool
	RequestID     string // queued request to redeem with RequestSecret
	RequestSecret string // one-time-grant redemption secret
	Env           map[string]string
	Stdin         []byte
}

// Resp is the server's answer. Word is empty when OK.
type Resp struct {
	OK            bool
	Word, Detail  string
	Out           []byte
	Values        map[string]string
	Status        *grants.Status
	RequestID     string // set when a request was queued
	RequestSecret string // never printed by the client
}

var exitCodes = map[string]int{
	"unsupported":  64,
	"no_reason":    65,
	"no_manifest":  66,
	"not_found":    67,
	"name_ref":     68,
	"locked":       69,
	"internal":     70,
	"unavailable":  71,
	"ambiguous":    72,
	"expired":      75,
	"not_approved": 77,
	"denied":       78,
}

// ExitCode maps a failure word to the client's exit status. An unknown or
// empty word is an internal error (70).
func ExitCode(word string) int {
	if c, ok := exitCodes[word]; ok {
		return c
	}
	return 70
}
