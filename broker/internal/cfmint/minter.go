package cfmint

import (
	"bytes"
	"strings"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// Error is what every serve and mint path returns. Word is a failure word the
// daemon maps to an exit code; Detail is safe to show a caller. Neither ever
// holds a minter value.
type Error struct{ Word, Detail string }

func (e *Error) Error() string { return e.Word + ": " + e.Detail }

// SealName is the name a minter's token is sealed under.
func SealName(minter string) string { return "cf-minter-" + minter }

// apiMinter builds the cfapi view of a configured minter around token. The
// slice is shared, not copied: the caller owns and clears it.
func apiMinter(c config.CFMinter, token []byte) cfapi.Minter {
	return cfapi.Minter{Name: c.Name, Kind: cfapi.Kind(c.Kind), AccountID: c.AccountID, Token: token}
}

// scrub removes every occurrence of token from s. cfapi already scrubs its own
// errors; this is the second wall, applied to anything this package stores or
// logs that came from a lower layer.
func scrub(s string, token []byte) string {
	if len(token) == 0 {
		return s
	}
	return strings.ReplaceAll(s, string(bytes.TrimSpace(token)), "[redacted]")
}

func zero(b []byte) { clear(b) }

// GroupsOf returns the permission groups a verification cached for a minter,
// in cfapi's form. Callers that build a Denier, Lines and Resolve for one
// decision pass this one snapshot to all three.
func GroupsOf(st store.CFMinterStatus) []cfapi.PermissionGroup {
	out := make([]cfapi.PermissionGroup, len(st.Groups))
	for i, g := range st.Groups {
		out[i] = cfapi.PermissionGroup{ID: g.ID, Name: g.Name, Scopes: append([]string(nil), g.Scopes...)}
	}
	return out
}

// ScopeSummary describes an approved scope for the audit log, from the
// minter's cached groups.
func ScopeSummary(a store.CFScopeApproval, st store.CFMinterStatus) string {
	s, err := cfscope.Parse(a.Scope)
	if err != nil {
		return ""
	}
	return cfscope.Summary(cfscope.Lines(s, GroupsOf(st)))
}
