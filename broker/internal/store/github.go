package store

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"
)

// GHScopeApproval is the owner's standing approval of one project's GitHub
// scope. Scope holds the ghscope form as JSON so this package does not import
// it. Digest names exactly what was approved; a manifest that digests
// differently needs a new approval.
type GHScopeApproval struct {
	Project, Origin, Minter, Digest string
	Scope                           json.RawMessage
	ApprovedAt                      time.Time
	Passkey                         string
	Identity                        GHIdentity
	// OriginBind is the digest of the [remote.*] entry (name, UID, label)
	// Origin had when it asked; "" for a local caller. A remote defined
	// under the same name with another entry, even while the broker was
	// stopped, does not match and inherits nothing.
	OriginBind string `json:",omitempty"`
}

// GHToken is an installation token the broker still tracks. The token value
// is never a field: Box is its ghbox record, which only the revocation
// private key opens. ArmEpoch and AllEpoch are the grants epochs the token was
// minted under; a bump ends it.
type GHToken struct {
	ID, Minter, Project, Origin, Change, Mode string
	// ExpiresAt is GitHub's expiry. WindowEnd is when the change window
	// closes, and GraceUntil when a replaced token is to be revoked.
	ExpiresAt, WindowEnd, GraceUntil time.Time
	ArmEpoch, AllEpoch               uint64
	// Revoking is set once the token is to be revoked; it is no longer
	// served.
	Revoking bool
	Digest   string
	// Scope is the non-secret summary of what the token grants
	// (ghscope.Summary, at most 300 bytes), for the audit log after the
	// approval or change it came from is gone.
	Scope string
	// Canonical is the token's complete scope in ghscope's canonical JSON,
	// non-secret: the audit of a revoke, recovery included, names every
	// repository and permission even when Scope is cut short.
	Canonical json.RawMessage `json:",omitempty"`
	Box       []byte
	// OriginBind is the OriginBind of the approval or change the token
	// was minted from.
	OriginBind string `json:",omitempty"`
}

// GHIdentity is the minter identity an approval or a change was granted
// against: the app, the installation and its account. A minter re-pointed
// in the config since then no longer matches, and nothing is minted from
// the approval until the owner approves again.
type GHIdentity struct {
	Account, ClientID string
	InstallationID    int64
}

// Matches reports whether two identities name the same installation.
// GitHub logins compare without regard to case.
func (i GHIdentity) Matches(o GHIdentity) bool {
	return i.ClientID == o.ClientID && i.InstallationID == o.InstallationID && strings.EqualFold(i.Account, o.Account)
}

// GHChange is an approved per-change request: tokens for Scope are minted as
// needed until Until. NoProject marks a request made outside any project.
// AllEpoch is the grants all epoch at approval: a lock all ends the change.
// Locked is set by a Lock that covers the change.
type GHChange struct {
	ID, Project, Origin, Minter, Digest string
	Scope                               json.RawMessage
	Window                              time.Duration
	ApprovedAt, Until                   time.Time
	Passkey                             string
	NoProject                           bool
	AllEpoch                            uint64
	Locked                              bool
	MintError                           string
	Identity                            GHIdentity
	// OriginBind is as for GHScopeApproval.
	OriginBind string `json:",omitempty"`
}

// GHMinterStatus is the last verification result for one configured minter,
// with the last minting failure.
type GHMinterStatus struct {
	OK                              bool
	Account, AccountType, Selection string
	Permissions                     map[string]string
	Suspended                       bool
	Checked                         time.Time
	Error, LastMintError            string
	// Verified is the minter's configured identity (app, installation,
	// account) when it was checked. A status whose Verified differs from
	// the minter's identity now says nothing about the minter as
	// configured: it counts as not verified.
	Verified GHIdentity `json:",omitzero"`
}

// GHState is everything github.json holds.
type GHState struct {
	Scopes  []GHScopeApproval
	Tokens  []GHToken
	Changes []GHChange
	Minters map[string]GHMinterStatus
}

func (g GHState) clone() GHState {
	out := GHState{
		Scopes:  slices.Clone(g.Scopes),
		Tokens:  slices.Clone(g.Tokens),
		Changes: slices.Clone(g.Changes),
		Minters: maps.Clone(g.Minters),
	}
	for i := range out.Scopes {
		out.Scopes[i].Scope = slices.Clone(out.Scopes[i].Scope)
	}
	for i := range out.Tokens {
		out.Tokens[i].Box = slices.Clone(out.Tokens[i].Box)
		out.Tokens[i].Canonical = slices.Clone(out.Tokens[i].Canonical)
	}
	for i := range out.Changes {
		out.Changes[i].Scope = slices.Clone(out.Changes[i].Scope)
	}
	for k, m := range out.Minters {
		m.Permissions = maps.Clone(m.Permissions)
		out.Minters[k] = m
	}
	return out
}

// GH returns a deep copy of the GitHub state.
func (s *Store) GH() GHState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gh.clone()
}

// UpdateGH applies f to a copy of the GitHub state and writes the result to
// github.json atomically. If f returns an error nothing is written and the
// state is unchanged. f runs under the store lock: it must not call back into
// the store.
func (s *Store) UpdateGH(f func(*GHState) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.gh.clone()
	if err := f(&next); err != nil {
		return err
	}
	return s.writeSnapshot(fileGH, next, func() { s.gh = next })
}
