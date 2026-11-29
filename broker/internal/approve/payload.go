// Package approve holds the cryptographic core of owner approvals. Every
// approval is a passkey assertion whose WebAuthn challenge is the SHA-256 of
// the canonical bytes of exactly what is being approved (Payload), so a
// signature cannot be replayed against a different request set.
package approve

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// Actions a Payload can carry. One payload may combine several components
// (approvals, unlock, once grants, denials): the page submits everything the
// owner ticked as a single assertion.
var actions = map[string]bool{
	"approve": true, "unlock": true, "revoke": true, "deny": true,
	"add-passkey": true, "once": true, "require-prf": true,
	"install": true, "config": true, "admin": true,
}

// Payload is the exact content an assertion approves.
type Payload struct {
	Action    string
	Approvals []store.Approval
	Unlock    *grants.Unlock
	Pending   []string // pending request IDs being approved
	Once      []string // pending request IDs granted once
	Deny      []string // pending request IDs denied
	Install   *Install
	Config    *ConfigChange
	Admin     string
	Exp       time.Time
	Nonce     []byte
}

// Install describes a broker/binary install the owner is approving.
type Install struct{ Commit, Subject, DiffStat, SHA256 string }

// ConfigChange describes a config file change the owner is approving.
type ConfigChange struct{ File, Diff, NewSHA256 string }

// ErrInvalidPayload is returned by Validate.
var ErrInvalidPayload = errors.New("approve: invalid payload")

// Validate checks that Action is known and at least one component is set.
func (p Payload) Validate() error {
	if !actions[p.Action] {
		return ErrInvalidPayload
	}
	if len(p.Approvals) == 0 && p.Unlock == nil && len(p.Pending) == 0 &&
		len(p.Once) == 0 && len(p.Deny) == 0 && p.Install == nil &&
		p.Config == nil && p.Admin == "" {
		return ErrInvalidPayload
	}
	return nil
}

// The canon* types fix field order and wire shape independently of the
// producer types, so a field added to store.Approval cannot silently change
// what existing signatures cover.
type canonApproval struct {
	Project    string `json:"project"`
	Ref        string `json:"ref"`
	Account    string `json:"account"`
	ApprovedAt string `json:"approved_at"`
	Passkey    string `json:"passkey"`
}

type canonUnlock struct {
	ArmNS    int64            `json:"arm_ns"`
	OpenNS   int64            `json:"open_ns"`
	OpenSets []string         `json:"open_sets"`
	ItemsNS  map[string]int64 `json:"items_ns"` // encoding/json sorts map keys
}

type canonPayload struct {
	Action    string          `json:"action"`
	Approvals []canonApproval `json:"approvals"`
	Unlock    *canonUnlock    `json:"unlock"`
	Pending   []string        `json:"pending"`
	Once      []string        `json:"once"`
	Deny      []string        `json:"deny"`
	Install   *Install        `json:"install"`
	Config    *ConfigChange   `json:"config"`
	Admin     string          `json:"admin"`
	Exp       string          `json:"exp"`
	Nonce     string          `json:"nonce"`
}

func utc(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func sortedCopy(in []string) []string {
	out := append([]string{}, in...) // never nil: [] not null
	sort.Strings(out)
	return out
}

// Canonical returns deterministic JSON for p: fixed field order, slices
// sorted, map keys sorted, times in UTC RFC3339Nano, Nonce base64url. Equal
// logical payloads yield identical bytes.
func Canonical(p Payload) []byte {
	c := canonPayload{
		Action:    p.Action,
		Approvals: make([]canonApproval, 0, len(p.Approvals)),
		Pending:   sortedCopy(p.Pending),
		Once:      sortedCopy(p.Once),
		Deny:      sortedCopy(p.Deny),
		Install:   p.Install,
		Config:    p.Config,
		Admin:     p.Admin,
		Exp:       utc(p.Exp),
		Nonce:     base64.RawURLEncoding.EncodeToString(p.Nonce),
	}
	for _, a := range p.Approvals {
		c.Approvals = append(c.Approvals, canonApproval{a.Project, a.Ref, a.Account, utc(a.ApprovedAt), a.Passkey})
	}
	sort.Slice(c.Approvals, func(i, j int) bool {
		x, y := c.Approvals[i], c.Approvals[j]
		if x.Project != y.Project {
			return x.Project < y.Project
		}
		if x.Ref != y.Ref {
			return x.Ref < y.Ref
		}
		if x.Account != y.Account {
			return x.Account < y.Account
		}
		if x.ApprovedAt != y.ApprovedAt {
			return x.ApprovedAt < y.ApprovedAt
		}
		return x.Passkey < y.Passkey
	})
	if u := p.Unlock; u != nil {
		cu := &canonUnlock{ArmNS: int64(u.Arm), OpenNS: int64(u.Open), OpenSets: sortedCopy(u.OpenSets), ItemsNS: map[string]int64{}}
		for k, v := range u.Items {
			cu.ItemsNS[k] = int64(v)
		}
		c.Unlock = cu
	}
	b, err := json.Marshal(c)
	if err != nil { // only strings, ints and structs of them: unreachable
		panic("approve: canonical marshal: " + err.Error())
	}
	return b
}
