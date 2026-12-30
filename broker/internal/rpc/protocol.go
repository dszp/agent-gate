// Package rpc is opgate's socket protocol: the request and response types,
// the exit-code table shared by server and client, and the daemon-side
// connection loop.
//
// One connection carries one exchange. The client sends, in order:
//  1. a leading message: "F" with the manifest fd attached (peer.SendFD), or
//     "N" with no fd (peer.SendNoFD);
//  2. one JSON Req line (at most 64 KiB);
//
// and the server answers with one JSON Resp line, then closes. A request with
// Wait != 0 holds the connection open until the final answer; the server
// sends exactly one response. A client that closes the connection while
// waiting cancels the handler's context.
package rpc

import (
	"time"

	"github.com/dszp/agent-gate/broker/internal/grants"
)

// WaitServerMax in Req.Wait asks the server to wait up to its own cap.
const WaitServerMax time.Duration = -1

// GitSignPayloadMax bounds the tag object a git-sign request carries in
// Stdin. The request line is capped at MaxRequest (64 KiB) and carries Stdin
// base64-encoded, so 32 KiB leaves room for the key and reason. Real tag
// objects are far smaller.
const GitSignPayloadMax = 32 << 10

// WordBadRequest reports an intake limit violation using the not_found exit status.
const WordBadRequest = "bad_request"

// Req is a client request. Secrets travel only in the response; Env holds
// op:// references to resolve, never values.
type Req struct {
	Op           string
	Args         []string
	ProjectLabel string
	CwdLabel     string
	Reason       string
	Account      string
	// Wait is how long the server may hold the connection open for an
	// approval. 0 means do not wait; WaitServerMax means "up to the server's
	// configured wait_max" (the client sends it for --once).
	Wait  time.Duration
	Once  bool
	Env   map[string]string
	Stdin []byte
}

// Resp is the server's answer. Word is empty when OK.
type Resp struct {
	OK           bool
	Word, Detail string
	Out          []byte
	Values       map[string]string
	Status       *grants.Status
	ItemKinds    map[string]string // status: config kind of every configured item
	ItemModes    map[string]string // status: mode of every configured item (window, per-use, budget)
	// CFConfigured is true when a [cloudflare.minter.*] is configured, so a
	// status with no live tokens can say "off" and a host without Cloudflare
	// shows nothing. CF lists the caller's origin's live tokens.
	CFConfigured bool
	CF           []CFStatus
	// CFCleanup counts tokens opgate stopped serving but could not delete
	// yet because their minter waits for the seal to open. Local callers only.
	CFCleanup int
	// GHConfigured is true when a [github.minter.*] is configured; GH lists
	// the caller's origin's live GitHub tokens. GHFallback is the configured
	// helper_fallback ("quit" or "askpass"): status carries it, and so does
	// every gh-token refusal, so the credential helper knows what to do.
	GHConfigured bool
	GH           []GHStatus
	GHFallback   string
	// GHMinters maps every configured GitHub minter's name to its account;
	// status only. opgate gh draft picks a minter by a remote's owner.
	GHMinters map[string]string
	PageURL   string // the opgate page address when configured: status gives the page, a queued request its row
	RequestID string // set when a request was queued (only when Wait was 0)
}

// CFStatus is one live Cloudflare token as status shows it: never its value.
// Kind is "daily" or "change"; Project or Change names it.
type CFStatus struct {
	Kind, Project, Change, Minter string
	Expires                       time.Time
}

// GHStatus is one live GitHub token as status shows it: never its value.
// Kind is "daily" or "change"; Project or Change names it. Expires is
// GitHub's expiry, Until the end of the window it was minted for (the daily
// arm's end, or the change's).
type GHStatus struct {
	Kind, Project, Change, Minter string
	Expires, Until                time.Time
}

var exitCodes = map[string]int{
	"unsupported":  64,
	"no_reason":    65,
	"no_manifest":  66,
	"not_found":    67,
	WordBadRequest: 67,
	"name_ref":     68,
	"locked":       69,
	"internal":     70,
	"unavailable":  71,
	"ambiguous":    72,
	"expired":      75,
	"not_approved": 77,
	"denied":       78,
	// Cloudflare and GitHub token failures.
	"scope_changed":     79,
	"scope_denied":      80,
	"scope_unsupported": 81,
	"mint_failed":       82,
}

// ExitCode maps a failure word to the client's exit status. An unknown or
// empty word is an internal error (70).
func ExitCode(word string) int {
	if c, ok := exitCodes[word]; ok {
		return c
	}
	return 70
}
