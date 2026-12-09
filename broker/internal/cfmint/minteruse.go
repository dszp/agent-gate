package cfmint

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// MinterUse counts the records that name one minter. Each is deleted, or
// mints, through that minter as configured.
type MinterUse struct {
	Tokens, Scopes, Changes, ItemsLeft int
}

// Any reports whether anything uses the minter.
func (u MinterUse) Any() bool { return u.Tokens+u.Scopes+u.Changes+u.ItemsLeft > 0 }

// What names the first kind of use, for a refusal that names one.
func (u MinterUse) What() string {
	switch {
	case u.Tokens > 0:
		return "a Cloudflare token"
	case u.Scopes > 0:
		return "an approved Cloudflare scope"
	case u.Changes > 0:
		return "an approved Cloudflare change"
	case u.ItemsLeft > 0:
		return "a stored token's 1Password item awaiting deletion"
	}
	return ""
}

// String counts every use, as in "1 token, 2 approved scopes".
func (u MinterUse) String() string {
	var parts []string
	add := func(n int, one, many string) {
		switch {
		case n == 1:
			parts = append(parts, "1 "+one)
		case n > 1:
			parts = append(parts, fmt.Sprintf("%d %s", n, many))
		}
	}
	add(u.Tokens, "token", "tokens")
	add(u.Scopes, "approved scope", "approved scopes")
	add(u.Changes, "approved change", "approved changes")
	add(u.ItemsLeft, "1Password item awaiting deletion", "1Password items awaiting deletion")
	return strings.Join(parts, ", ")
}

// MinterUses counts the records that name minter: token records, approved
// scopes, per-change requests neither locked nor past their Until, and
// stored items awaiting deletion. A locked change strands nothing: its
// token, if it has one, is counted as a token.
//
// With account set, only records known to be made in another account
// count, and items left do not (they are 1Password's, not Cloudflare's):
// those are the records a minter moved to account would not reach.
func MinterUses(st store.CFState, minter, account string, now time.Time) MinterUse {
	other := func(a string) bool { return account == "" || (a != "" && a != account) }
	var u MinterUse
	for _, t := range st.Tokens {
		if t.Minter == minter && other(TokenAccount(st, t)) {
			u.Tokens++
		}
	}
	for _, a := range st.Scopes {
		if a.Minter == minter && other(a.AccountID) {
			u.Scopes++
		}
	}
	for _, c := range st.Changes {
		if c.Minter == minter && !c.Locked && now.Before(c.Until) && other(c.AccountID) {
			u.Changes++
		}
	}
	if account == "" {
		for _, l := range st.ItemsLeft {
			if l.Minter == minter {
				u.ItemsLeft++
			}
		}
	}
	return u
}

// TokenAccount is the account a token record was minted in, "" when it is
// not known: its own Account, or for a record written before that field,
// the account of the approval or change it was minted from while that
// stands. A user minter's multi-account change has none.
func TokenAccount(st store.CFState, t store.CFToken) string {
	if t.Account != "" {
		return t.Account
	}
	if t.Mode == "change" {
		if i := slices.IndexFunc(st.Changes, func(c store.CFChange) bool { return c.ID == t.Change && c.Minter == t.Minter }); i >= 0 {
			return st.Changes[i].AccountID
		}
		return ""
	}
	if i := slices.IndexFunc(st.Scopes, func(a store.CFScopeApproval) bool { return a.Project == t.Project && a.Minter == t.Minter }); i >= 0 {
		return st.Scopes[i].AccountID
	}
	return ""
}

// MinterProblem is a minter the records need that the config does not give
// as they were made: Missing when the config has no such minter, otherwise
// an account minter whose records were made in another account.
type MinterProblem struct {
	Minter  string
	Missing bool
	Use     MinterUse
}

// MinterProblems checks the records against cfg (nil: no Cloudflare
// section), by minter name. A reload that would cause a problem is refused
// (MinterUses through the daemon's reload check); this finds the ones a
// broker started with.
func MinterProblems(cfg *config.Cloudflare, st store.CFState, now time.Time) []MinterProblem {
	names := map[string]bool{}
	for _, t := range st.Tokens {
		names[t.Minter] = true
	}
	for _, a := range st.Scopes {
		names[a.Minter] = true
	}
	for _, c := range st.Changes {
		names[c.Minter] = true
	}
	for _, l := range st.ItemsLeft {
		names[l.Minter] = true
	}
	var out []MinterProblem
	for _, name := range slices.Sorted(maps.Keys(names)) {
		var mc config.CFMinter
		ok := false
		if cfg != nil {
			mc, ok = cfg.Minters[name]
		}
		switch {
		case !ok:
			if u := MinterUses(st, name, "", now); u.Any() {
				out = append(out, MinterProblem{Minter: name, Missing: true, Use: u})
			}
		case cfapi.Kind(mc.Kind) == cfapi.KindAccount:
			if u := MinterUses(st, name, mc.AccountID, now); u.Any() {
				out = append(out, MinterProblem{Minter: name, Use: u})
			}
		}
	}
	return out
}
