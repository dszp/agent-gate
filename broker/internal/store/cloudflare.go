package store

import (
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// CFScopeApproval is the owner's standing approval of one project's
// Cloudflare scope. Scope and Policies hold the cfscope and cfapi forms as
// JSON so this package does not import them. Digest names exactly what was
// approved; a manifest that digests differently needs a new approval.
//
// In stored mode, Vault is the project vault the token is written to and
// Lifetime its lifetime from ApprovedAt. StoredItem is the 1Password item
// ID opgate created there, the only item it ever edits or deletes;
// StoredError is why the last stored mint or item write failed.
type CFScopeApproval struct {
	Project, Origin, Minter, Digest, AccountID, Mode, Vault, StoredItem string
	Scope, Policies                                                     json.RawMessage
	Lifetime                                                            time.Duration
	ApprovedAt                                                          time.Time
	Passkey                                                             string
	StoredError                                                         string `json:",omitempty"`
	// StoredToken is the ID of the token StoredItem holds, recorded with
	// it once the item write succeeded. A refresh replaces this token, and
	// no other.
	StoredToken string `json:",omitempty"`
	// StoredRewrite is set when a write of StoredItem ended unclear: the
	// item may hold StoredToken or the token before it. The next refresh
	// writes the item again, whatever StoredToken's expiry, and clears it.
	StoredRewrite bool `json:",omitempty"`
}

// CFToken is a minted token the broker still tracks. It never holds the
// token value: held tokens live in memory only. ArmEpoch and AllEpoch are
// the grants epochs the token was minted under; a bump ends it.
type CFToken struct {
	ID, Minter, Name, Project, Origin, Change, Mode string
	Expires, GraceUntil                             time.Time
	ArmEpoch, AllEpoch                              uint64
	Deleting                                        bool
	// IP is the public address this host had when the token was minted with
	// minted_ip = "egress": the token is filtered to it. "" for a token with
	// no egress filter (none, configured CIDRs, or a remote caller's).
	IP string
	// Filter is the client IP filter the token was minted with (its IPIn),
	// whatever its source. A serve compares it with what the minter's
	// minted_ip asks for now, so a config reload that changes the filter
	// ends the token.
	Filter []string
	// MinterKind and Account are the kind of the minter that minted the
	// token and, for an account minter, its account ("" for a user
	// minter's). A delete through a minter now configured as another kind
	// or account is not sent: it would answer not found, which counts as
	// deleted. A record from before them has neither until the startup
	// backfill (cfmint BackfillTokens).
	MinterKind string `json:",omitempty"`
	Account    string `json:",omitempty"`
	// PendingExpires is an expiry an in-place update may have set at
	// Cloudflare without the record being told: it is written before the
	// update is sent and folded into Expires once the update is read
	// back. A record no minter can delete is dropped only after the later
	// of the two (cfmint LastExpiry).
	PendingExpires time.Time `json:",omitzero"`
	// Digest is the digest of the approval a daily token was minted from.
	// An in-place extension re-sends that approval's policies only while
	// the approval standing for the project still has this digest. ""
	// for a record from before it, which is replaced instead of extended.
	Digest string `json:",omitempty"`
}

// CFChange is an approved per-change token request, kept until its Until
// has passed and its token record is gone. AccountID is set only when the
// scope names one account. AllEpoch is the grants all epoch at approval: a
// lock all ends the change. TokenID names the token once one is minted; a
// change is minted at most once, so a locked or deleted token is never
// replaced (ruling F16). Locked is set by a Lock that covers the change.
type CFChange struct {
	ID, Project, Origin, Minter, Digest, AccountID string
	Scope, Policies                                json.RawMessage
	Lifetime                                       time.Duration
	ApprovedAt, Until                              time.Time
	Passkey, MintError                             string
	AllEpoch                                       uint64
	TokenID                                        string
	Locked                                         bool
}

// CFGroup is a permission group the minter reported: its ID, its name and
// the resource scopes it applies to.
type CFGroup struct {
	ID, Name string
	Scopes   []string
}

// CFMinterStatus is the last verification result for one configured minter.
type CFMinterStatus struct {
	Status, LastError, ExpiryUpdate string
	Expires, VerifiedAt             time.Time
	Groups                          []CFGroup
}

// CFItemLeft is a stored-mode token's 1Password item opgate has not deleted
// yet: its token is not deleted yet, or the delete failed. A reconcile pass
// retries it while the seal is open, and the page lists it. Error is a fixed
// classification, never op's output. Revoked is set when the item's
// approval was revoked: deleting the item completes the revoke.
type CFItemLeft struct {
	Project, Minter, Vault, Item, Error string
	Revoked                             bool `json:",omitempty"`
	At                                  time.Time
}

// CFState is everything cloudflare.json holds.
type CFState struct {
	Scopes    []CFScopeApproval
	Tokens    []CFToken
	Changes   []CFChange
	Minters   map[string]CFMinterStatus
	ItemsLeft []CFItemLeft `json:",omitempty"`
}

func (c CFState) clone() CFState {
	out := CFState{
		Scopes:  slices.Clone(c.Scopes),
		Tokens:  slices.Clone(c.Tokens),
		Changes: slices.Clone(c.Changes),

		ItemsLeft: slices.Clone(c.ItemsLeft),
	}
	for i := range out.Scopes {
		out.Scopes[i].Scope = slices.Clone(out.Scopes[i].Scope)
		out.Scopes[i].Policies = slices.Clone(out.Scopes[i].Policies)
	}
	for i := range out.Changes {
		out.Changes[i].Scope = slices.Clone(out.Changes[i].Scope)
		out.Changes[i].Policies = slices.Clone(out.Changes[i].Policies)
	}
	if c.Minters != nil {
		out.Minters = maps.Clone(c.Minters)
		for k, m := range out.Minters {
			groups := make([]CFGroup, len(m.Groups))
			for i, g := range m.Groups {
				g.Scopes = slices.Clone(g.Scopes)
				groups[i] = g
			}
			if m.Groups == nil {
				groups = nil
			}
			m.Groups = groups
			out.Minters[k] = m
		}
	}
	return out
}

// CF returns a deep copy of the Cloudflare state.
func (s *Store) CF() CFState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cf.clone()
}

// UpdateCF applies f to a copy of the Cloudflare state and writes the result
// to cloudflare.json atomically. If f returns an error nothing is written and
// the state is unchanged. f runs under the store lock: it must not call back
// into the store.
func (s *Store) UpdateCF(f func(*CFState) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cf.clone()
	if err := f(&next); err != nil {
		return err
	}
	return s.writeSnapshot(fileCF, next, func() { s.cf = next })
}

// ProjectRoute reports whether vaultID may hold stored-mode Cloudflare
// tokens, and the route that writes it: exactly one account's project token
// reaches it, no shared or sensitive token does, and it is not sensitive. A
// long-lived token in a vault a shared token also reads would be served to
// every project, so such a vault is refused. routes is a NameCache.Routes.
func ProjectRoute(routes map[string]map[string][]TokenRef, sensitive map[string]bool, vaultID string) (TokenRef, bool) {
	r := routes[vaultID]
	if vaultID == "" || sensitive[vaultID] || len(r["shared"]) > 0 || len(r["sensitive"]) > 0 || len(r["project"]) != 1 {
		return TokenRef{}, false
	}
	return r["project"][0], true
}
