// Package approve holds the cryptographic core of owner approvals. Every
// approval is a passkey assertion whose WebAuthn challenge is the SHA-256 of
// the canonical bytes of exactly what is being approved (Payload), so a
// signature cannot be replayed against a different request set.
package approve

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	Action      string
	Approvals   []store.Approval
	Unlock      *grants.Unlock
	Pending     []string                  // pending request IDs being approved
	Once        []string                  // pending request IDs granted once
	OnceTargets map[string]store.Approval // resolved ref actions, indexed by pending ID
	Deny        []string                  // pending request IDs denied
	Install     *Install
	Config      *ConfigChange
	NewPasskey  *NewPasskey // required for add-passkey, rejected otherwise
	Admin       string
	// Via names how an admin request reached the broker when it was not
	// root on the host: ViaDeploySSH for the deploy SSH forced command.
	// It is signed and shown, so the owner can tell it apart.
	Via          string
	PRFRequested bool
	// CF approves Cloudflare requests: every decision's ID is also listed
	// in Pending, so the row is removed with the rest. CFRevoke lists the
	// projects whose approved Cloudflare scope a revoke removes.
	CF       []CFDecision
	CFRevoke []string
	// GH approves GitHub requests, as CF does Cloudflare ones: every
	// decision's ID is also in Pending. GHRevoke lists the projects whose
	// approved GitHub scope a revoke removes.
	GH       []GHDecision
	GHRevoke []string
	Exp      time.Time
	Nonce    []byte // Challenges.Issue overwrites this with 32 random bytes
}

// CFDecision approves one pending Cloudflare request. Kind is "scope" (a
// project's standing scope) or "change" (one short-lived token). Digest is
// the cfscope digest of the exact scope shown; Mode, Vault and Lifetime are
// the owner's choices for it.
type CFDecision struct {
	ID, Kind, Project, Minter, Digest, Mode, Vault string
	Lifetime                                       time.Duration
}

var cfKinds = map[string]bool{"scope": true, "change": true}

// GHDecision approves one pending GitHub request. Kind is "scope" (a
// project's standing scope) or "change" (a window of per-change tokens).
// Digest is the ghscope digest of the exact request shown. Window is the
// change window the owner chose, at most the one requested; a scope
// decision has none.
type GHDecision struct {
	ID, Kind, Project, Minter, Digest string
	Window                            time.Duration
}

// NewPasskey names the credential an add-passkey approval authorizes: its
// base64url credential id and the hex SHA-256 of its SPKI public key.
type NewPasskey struct{ ID, SPKISHA256 string }

// Install describes a broker/binary install the owner is approving.
type Install struct{ Commit, Subject, DiffStat, SHA256 string }

// ConfigChange describes a config file change the owner is approving.
type ConfigChange struct{ File, Diff, NewSHA256 string }

// AdminNeedsSeal reports whether an admin operation writes sealed data (an
// account token, a Cloudflare or GitHub minter or an SSH key). Approving one requests PRF output so the
// broker can open the seal for that operation alone.
func AdminNeedsSeal(target string) bool {
	op, _, _ := strings.Cut(target, " ")
	return op == "enroll-token" || op == "enroll-cf-minter" || op == "enroll-gh-minter" || op == "ssh-import" || op == "ssh-new"
}

// ViaDeploySSH marks an admin request made through the deploy SSH forced
// command, which an agent can drive.
const ViaDeploySSH = "deploy-ssh"

// ErrInvalidPayload is returned by Validate.
var ErrInvalidPayload = errors.New("approve: invalid payload")

// Validate checks that Action is known, at least one component is set,
// NewPasskey is present exactly when Action is add-passkey, and every string
// is valid UTF-8 (encoding/json would otherwise map distinct invalid bytes to
// U+FFFD and make Canonical non-injective). Identifier-like fields (projects,
// refs, accounts, ids, hashes, map keys) also reject control characters;
// free-text fields (subject, diff, diffstat, admin) may contain newlines.
func (p Payload) Validate() error {
	if !actions[p.Action] || (p.Via != "" && p.Via != ViaDeploySSH) {
		return ErrInvalidPayload
	}
	if len(p.Approvals) == 0 && p.Unlock == nil && len(p.Pending) == 0 &&
		len(p.Once) == 0 && len(p.Deny) == 0 && p.Install == nil &&
		p.Config == nil && p.NewPasskey == nil && p.Admin == "" &&
		len(p.CF) == 0 && len(p.CFRevoke) == 0 && len(p.GH) == 0 && len(p.GHRevoke) == 0 {
		return ErrInvalidPayload
	}
	if err := p.validateCF(); err != nil {
		return err
	}
	if err := p.validateGH(); err != nil {
		return err
	}
	if (p.Action == "add-passkey") != (p.NewPasskey != nil) {
		return ErrInvalidPayload
	}
	if p.NewPasskey != nil && (p.NewPasskey.ID == "" || p.NewPasskey.SPKISHA256 == "") {
		return ErrInvalidPayload
	}
	ident := []string{p.Action}
	ident = append(ident, p.Pending...)
	ident = append(ident, p.Once...)
	ident = append(ident, p.Deny...)
	for _, a := range p.Approvals {
		ident = append(ident, a.Project, a.Ref, a.Account, a.Passkey)
	}
	for id, target := range p.OnceTargets {
		ident = append(ident, id, target.Project, target.Ref, target.Account)
		if target.ApprovedAt != (time.Time{}) || target.Passkey != "" {
			return ErrInvalidPayload
		}
	}
	if u := p.Unlock; u != nil {
		ident = append(ident, u.OpenSets...)
		for name, o := range u.RemoteOpen {
			ident = append(ident, name)
			ident = append(ident, o.Sets...)
		}
		for k := range u.Items {
			ident = append(ident, k)
		}
	}
	free := []string{p.Admin}
	if i := p.Install; i != nil {
		ident = append(ident, i.Commit, i.SHA256)
		free = append(free, i.Subject, i.DiffStat)
	}
	if c := p.Config; c != nil {
		ident = append(ident, c.File, c.NewSHA256)
		free = append(free, c.Diff)
	}
	if n := p.NewPasskey; n != nil {
		ident = append(ident, n.ID, n.SPKISHA256)
	}
	for _, d := range p.CF {
		ident = append(ident, d.ID, d.Kind, d.Project, d.Minter, d.Digest, d.Mode, d.Vault)
	}
	ident = append(ident, p.CFRevoke...)
	for _, d := range p.GH {
		ident = append(ident, d.ID, d.Kind, d.Project, d.Minter, d.Digest)
	}
	ident = append(ident, p.GHRevoke...)
	for _, s := range ident {
		if !utf8.ValidString(s) || containsControl(s) {
			return ErrInvalidPayload
		}
	}
	for _, s := range free {
		if !utf8.ValidString(s) {
			return ErrInvalidPayload
		}
	}
	return nil
}

// validateCF checks the Cloudflare components' shape. A decision's row must be
// in Pending (ruling F6), so the store removes it with the rest of the
// selection and a row that is no longer pending fails the whole approval.
func (p Payload) validateCF() error {
	if len(p.CF) > 0 && p.Action == "revoke" {
		return ErrInvalidPayload
	}
	if len(p.CFRevoke) > 0 && p.Action != "revoke" {
		return ErrInvalidPayload
	}
	seen := map[string]bool{}
	for _, d := range p.CF {
		if d.ID == "" || seen[d.ID] || !cfKinds[d.Kind] || d.Lifetime < 0 || !slices.Contains(p.Pending, d.ID) {
			return ErrInvalidPayload
		}
		seen[d.ID] = true
	}
	for _, project := range p.CFRevoke {
		if project == "" {
			return ErrInvalidPayload
		}
	}
	return nil
}

// validateGH checks the GitHub components' shape, as validateCF does
// Cloudflare's. A row is decided once: as a GitHub decision or a Cloudflare
// one, never both.
func (p Payload) validateGH() error {
	if len(p.GH) > 0 && p.Action == "revoke" {
		return ErrInvalidPayload
	}
	if len(p.GHRevoke) > 0 && p.Action != "revoke" {
		return ErrInvalidPayload
	}
	seen := map[string]bool{}
	for _, d := range p.CF {
		seen[d.ID] = true
	}
	for _, d := range p.GH {
		if d.ID == "" || seen[d.ID] || !cfKinds[d.Kind] || d.Window < 0 || (d.Kind == "scope" && d.Window != 0) ||
			!slices.Contains(p.Pending, d.ID) {
			return ErrInvalidPayload
		}
		seen[d.ID] = true
	}
	for _, project := range p.GHRevoke {
		if project == "" {
			return ErrInvalidPayload
		}
	}
	return nil
}

func containsControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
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
	// omitempty keeps an unlock without remote windows byte-identical to
	// the form signed before remote machines existed.
	RemoteOpen map[string]canonOpen `json:"remote_open,omitempty"`
}

type canonOpen struct {
	NS   int64    `json:"ns"`
	Sets []string `json:"sets"`
}

type canonInstall struct {
	Commit   string `json:"commit"`
	Subject  string `json:"subject"`
	DiffStat string `json:"diff_stat"`
	SHA256   string `json:"sha256"`
}

type canonConfig struct {
	File      string `json:"file"`
	Diff      string `json:"diff"`
	NewSHA256 string `json:"new_sha256"`
}

type canonNewPasskey struct {
	ID         string `json:"id"`
	SPKISHA256 string `json:"spki_sha256"`
}

type canonCF struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Project    string `json:"project"`
	Minter     string `json:"minter"`
	Digest     string `json:"digest"`
	Mode       string `json:"mode"`
	Vault      string `json:"vault"`
	LifetimeNS int64  `json:"lifetime_ns"`
}

type canonGH struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Project  string `json:"project"`
	Minter   string `json:"minter"`
	Digest   string `json:"digest"`
	WindowNS int64  `json:"window_ns"`
}

type canonPayload struct {
	Action       string                   `json:"action"`
	Approvals    []canonApproval          `json:"approvals"`
	Unlock       *canonUnlock             `json:"unlock"`
	Pending      []string                 `json:"pending"`
	Once         []string                 `json:"once"`
	OnceTargets  map[string]canonApproval `json:"once_targets,omitempty"`
	Deny         []string                 `json:"deny"`
	Install      *canonInstall            `json:"install"`
	Config       *canonConfig             `json:"config"`
	NewPasskey   *canonNewPasskey         `json:"new_passkey"`
	Admin        string                   `json:"admin"`
	Via          string                   `json:"via,omitempty"`
	PRFRequested bool                     `json:"prf_requested,omitempty"`
	// omitempty keeps a payload without Cloudflare content byte-identical
	// to the form signed before Cloudflare tokens existed.
	CF       []canonCF `json:"cf,omitempty"`
	CFRevoke []string  `json:"cf_revoke,omitempty"`
	// omitempty keeps a payload without GitHub content byte-identical to
	// the form signed before GitHub tokens existed.
	GH       []canonGH `json:"gh,omitempty"`
	GHRevoke []string  `json:"gh_revoke,omitempty"`
	Exp      string    `json:"exp"`
	Nonce    string    `json:"nonce"`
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
		Action:       p.Action,
		Approvals:    make([]canonApproval, 0, len(p.Approvals)),
		Pending:      sortedCopy(p.Pending),
		Once:         sortedCopy(p.Once),
		Deny:         sortedCopy(p.Deny),
		Admin:        p.Admin,
		Via:          p.Via,
		PRFRequested: p.PRFRequested,
		Exp:          utc(p.Exp),
		Nonce:        base64.RawURLEncoding.EncodeToString(p.Nonce),
	}
	if len(p.OnceTargets) > 0 {
		c.OnceTargets = make(map[string]canonApproval, len(p.OnceTargets))
		for id, a := range p.OnceTargets {
			c.OnceTargets[id] = canonApproval{Project: a.Project, Ref: a.Ref, Account: a.Account}
		}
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
	if i := p.Install; i != nil {
		c.Install = &canonInstall{i.Commit, i.Subject, i.DiffStat, i.SHA256}
	}
	if f := p.Config; f != nil {
		c.Config = &canonConfig{f.File, f.Diff, f.NewSHA256}
	}
	if n := p.NewPasskey; n != nil {
		c.NewPasskey = &canonNewPasskey{n.ID, n.SPKISHA256}
	}
	for _, d := range p.CF {
		c.CF = append(c.CF, canonCF{d.ID, d.Kind, d.Project, d.Minter, d.Digest, d.Mode, d.Vault, int64(d.Lifetime)})
	}
	sort.Slice(c.CF, func(i, j int) bool { return c.CF[i].ID < c.CF[j].ID })
	if len(p.CFRevoke) > 0 {
		c.CFRevoke = sortedCopy(p.CFRevoke)
	}
	for _, d := range p.GH {
		c.GH = append(c.GH, canonGH{d.ID, d.Kind, d.Project, d.Minter, d.Digest, int64(d.Window)})
	}
	sort.Slice(c.GH, func(i, j int) bool { return c.GH[i].ID < c.GH[j].ID })
	if len(p.GHRevoke) > 0 {
		c.GHRevoke = sortedCopy(p.GHRevoke)
	}
	if u := p.Unlock; u != nil {
		cu := &canonUnlock{ArmNS: int64(u.Arm), OpenNS: int64(u.Open), OpenSets: sortedCopy(u.OpenSets), ItemsNS: map[string]int64{}}
		for k, v := range u.Items {
			cu.ItemsNS[k] = int64(v)
		}
		for name, o := range u.RemoteOpen {
			if cu.RemoteOpen == nil {
				cu.RemoteOpen = map[string]canonOpen{}
			}
			cu.RemoteOpen[name] = canonOpen{int64(o.Duration), sortedCopy(o.Sets)}
		}
		c.Unlock = cu
	}
	b, err := json.Marshal(c)
	if err != nil { // only strings, ints and structs of them: unreachable
		panic("approve: canonical marshal: " + err.Error())
	}
	return b
}
