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

// MinterUses counts every record that names minter: token records,
// approved scopes, per-change requests neither locked nor past their Until,
// and stored items awaiting deletion. A locked change strands nothing: its
// token, if it has one, is counted as a token. These are what a config
// without the minter strands.
func MinterUses(st store.CFState, minter string, now time.Time) MinterUse {
	var u MinterUse
	for _, t := range st.Tokens {
		if t.Minter == minter {
			u.Tokens++
		}
	}
	for _, a := range st.Scopes {
		if a.Minter == minter {
			u.Scopes++
		}
	}
	for _, c := range st.Changes {
		if c.Minter == minter && liveChange(c, now) {
			u.Changes++
		}
	}
	for _, l := range st.ItemsLeft {
		if l.Minter == minter {
			u.ItemsLeft++
		}
	}
	return u
}

func liveChange(c store.CFChange, now time.Time) bool { return !c.Locked && now.Before(c.Until) }

// Reaches reports whether a minter of kind and account (as configured now)
// reaches the token: the token was minted by that kind and, for an account
// minter, in that account. A record with an Account but no MinterKind was
// minted by an account minter in that account. known is false only for a
// record with neither.
func Reaches(kind cfapi.Kind, account string, t store.CFToken) (ok, known bool) {
	tkind := cfapi.Kind(t.MinterKind)
	switch {
	case tkind == "" && t.Account == "":
		return true, false
	case tkind == "":
		tkind = cfapi.KindAccount
	}
	return tkind == kind && (kind != cfapi.KindAccount || t.Account == account), true
}

// accountReaches reports whether an approval or change made for account
// (its stored AccountID) mints through mc: always for a user minter, and
// for an account minter only in its own account. known is false for a
// change that names no single account.
func accountReaches(mc config.CFMinter, account string) (ok, known bool) {
	if cfapi.Kind(mc.Kind) != cfapi.KindAccount {
		return true, true
	}
	if account == "" {
		return true, false
	}
	return account == mc.AccountID, true
}

// MinterMismatch counts the records naming minter that mc (the minter as
// configured now, or as a reload would configure it) does not reach:
// tokens minted by another kind or in another account, and approvals and
// live changes made for another account. Items left are 1Password's and
// never count. With strict, a record whose kind or account is not known
// counts too: a reload must not move a minter away from records it cannot
// place.
func MinterMismatch(st store.CFState, minter string, mc config.CFMinter, now time.Time, strict bool) MinterUse {
	miss := func(ok, known bool) bool { return (known && !ok) || (strict && !known) }
	var u MinterUse
	for _, t := range st.Tokens {
		if t.Minter == minter && miss(Reaches(cfapi.Kind(mc.Kind), mc.AccountID, t)) {
			u.Tokens++
		}
	}
	for _, a := range st.Scopes {
		if a.Minter == minter && miss(accountReaches(mc, a.AccountID)) {
			u.Scopes++
		}
	}
	for _, c := range st.Changes {
		if c.Minter == minter && liveChange(c, now) && miss(accountReaches(mc, c.AccountID)) {
			u.Changes++
		}
	}
	return u
}

// MinterProblem is a minter the records need that the config does not give
// as they were made: Missing when the config has no such minter, otherwise
// one whose kind or account changed under its records.
type MinterProblem struct {
	Minter  string
	Missing bool
	Use     MinterUse
}

// MinterProblems checks the records against cfg (nil: no Cloudflare
// section), by minter name. A reload that would cause a problem is refused
// (the daemon's reload check); this finds the ones a broker started with.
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
		if !ok {
			if u := MinterUses(st, name, now); u.Any() {
				out = append(out, MinterProblem{Minter: name, Missing: true, Use: u})
			}
		} else if u := MinterMismatch(st, name, mc, now, false); u.Any() {
			out = append(out, MinterProblem{Minter: name, Use: u})
		}
	}
	return out
}

// BackfillTokens gives each token record from before MinterKind and
// Account both, once, at startup and before MinterProblems, so the delete
// guard holds after the approval is revoked. What the record holds wins: a
// record with an Account is an account minter's, and its Account is never
// replaced. Otherwise the account comes from the approval or change it was
// minted from (while it stands), and the kind from the minter as
// configured now, which nothing in the record then contradicts. A record
// whose minter is not configured, or whose approval is gone, stays unknown.
func (m *Manager) BackfillTokens() {
	cfg := m.d.Config()
	if cfg == nil || !slices.ContainsFunc(m.d.Store.CF().Tokens, func(t store.CFToken) bool { return t.MinterKind == "" }) {
		return
	}
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		for i := range s.Tokens {
			t := &s.Tokens[i]
			if t.MinterKind != "" {
				continue
			}
			if t.Account != "" {
				t.MinterKind = string(cfapi.KindAccount)
				continue
			}
			mc, ok := cfg.Minters[t.Minter]
			switch {
			case !ok:
			case cfapi.Kind(mc.Kind) == cfapi.KindUser:
				t.MinterKind = mc.Kind
			default:
				if acct := approvalAccount(*s, *t); acct != "" {
					t.MinterKind, t.Account = mc.Kind, acct
				}
			}
		}
		return nil
	})
}

// approvalAccount is the account of the approval or change t was minted
// from, "" when that is gone or names no single account.
func approvalAccount(st store.CFState, t store.CFToken) string {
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
