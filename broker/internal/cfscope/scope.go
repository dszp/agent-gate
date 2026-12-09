// Package cfscope is the pure side of minted Cloudflare tokens: it parses a
// scope, refuses what the deny list forbids however it is phrased, and turns
// a scope into token policies. It does no network I/O of its own.
package cfscope

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
)

// Failure words. They are the broker's wire words for a refused scope.
const (
	WordDenied      = "scope_denied"
	WordUnsupported = "scope_unsupported"
	WordBadRequest  = "bad_request"
)

const (
	maxRaw       = 16 * 1024
	maxGroups    = 64
	maxResources = 64
	maxGroupName = 100
)

// Error is a refusal with a failure word the caller maps to an exit code.
type Error struct{ Word, Detail string }

func (e *Error) Error() string { return e.Word + ": " + e.Detail }

func badf(format string, a ...any) *Error {
	return &Error{Word: WordBadRequest, Detail: fmt.Sprintf(format, a...)}
}

// AccountScope is what a token may do inside one account. Workers and Zones
// map a name to the permission groups held on that one resource. Account
// groups apply to the whole account; AllZones groups to every zone in it.
type AccountScope struct {
	AccountID string              `json:"account_id,omitempty"`
	Workers   map[string][]string `json:"workers,omitempty"`
	Account   []string            `json:"account,omitempty"`
	Zones     map[string][]string `json:"zones,omitempty"`
	AllZones  []string            `json:"all_zones,omitempty"`
}

// Scope is a request for a token. It is read from the flat form (one account,
// its fields beside "minter") or {"minter", "accounts": [...]}.
type Scope struct {
	Minter   string
	Accounts []AccountScope
}

// wire is both JSON forms at once. Embedding inlines the flat fields.
type wire struct {
	Minter string `json:"minter,omitempty"`
	AccountScope
	Accounts []AccountScope `json:"accounts,omitempty"`
}

var (
	workerRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	accountRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	labelRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func validZone(z string) bool {
	if z == "" || len(z) > 253 {
		return false
	}
	for _, l := range strings.Split(z, ".") {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}

func validGroup(g string) error {
	if strings.TrimSpace(g) == "" {
		return badf("a permission group name is empty")
	}
	if len(g) > maxGroupName {
		return badf("a permission group name is longer than %d characters", maxGroupName)
	}
	for _, r := range g {
		if !unicode.IsPrint(r) {
			return badf("a permission group name has a control or unprintable character")
		}
	}
	return nil
}

func collapse(s string) string { return strings.Join(strings.Fields(s), " ") }

// Parse reads a scope from JSON. It refuses unknown keys, bad names, an empty
// scope and anything over the size and count limits, all as bad_request.
func Parse(raw []byte) (Scope, error) {
	var s Scope
	if len(raw) > maxRaw {
		return s, badf("scope is larger than %d bytes", maxRaw)
	}
	if err := s.UnmarshalJSON(raw); err != nil {
		return Scope{}, err
	}
	return s, nil
}

// UnmarshalJSON accepts both forms and validates the result.
func (s *Scope) UnmarshalJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var w wire
	if err := dec.Decode(&w); err != nil {
		return badf("scope is not valid: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return badf("scope has data after the JSON value")
	}
	flatSet := w.AccountID != "" || len(w.Workers) > 0 || len(w.Account) > 0 || len(w.Zones) > 0 || len(w.AllZones) > 0
	var out Scope
	out.Minter = w.Minter
	switch {
	case flatSet && len(w.Accounts) > 0:
		return badf("scope mixes the flat form with accounts")
	case len(w.Accounts) > 0:
		out.Accounts = w.Accounts
	case flatSet:
		out.Accounts = []AccountScope{w.AccountScope}
	}
	if err := out.validate(); err != nil {
		return err
	}
	*s = out
	return nil
}

// refuseWorkers is false only in cfscope's own tests, which still exercise
// the per-Worker resolve path that stays for when Cloudflare's format is
// confirmed.
var refuseWorkers = true

func (s Scope) validate() error {
	if len(s.Accounts) == 0 {
		return badf("scope grants nothing")
	}
	groups, resources := 0, 0
	seen := map[string]bool{}
	for _, a := range s.Accounts {
		if a.AccountID != "" && !accountRe.MatchString(a.AccountID) {
			return badf("account_id must be 32 lower-case hex characters")
		}
		if len(s.Accounts) > 1 {
			if a.AccountID == "" {
				return badf("every account in a multi-account scope needs account_id")
			}
			if seen[a.AccountID] {
				return badf("account_id %s appears twice", a.AccountID)
			}
			seen[a.AccountID] = true
		}
		// Per-Worker scoping waits on a confirmed Cloudflare resource format:
		// Cloudflare rejected the policy WorkerResource builds (400 "Token
		// creation request was rejected") on the first live deploy. The
		// WorkerResource and resolve paths stay for when it is confirmed;
		// until then a non-empty workers key is refused here.
		// Known path to re-enable it: a dashboard-built per-Worker token
		// uses {"com.cloudflare.api.account.<acct>":
		// {"com.cloudflare.edge.worker.script.<script id>": "*"}}, where
		// <script id> is the Worker's 32-hex ID (for example
		// 00000000000000000000000000000001), not its name, plus four
		// permission groups the account minters' own grant does not hold,
		// so minters cannot grant them yet.
		if refuseWorkers && len(a.Workers) > 0 {
			return badf("the workers key is not supported: Cloudflare rejects per-Worker tokens; use account: [\"%s\"] instead (it covers every Worker in the account)", cfapi.GroupWorkersScriptsWrite)
		}
		granted := 0
		check := func(gs []string) error {
			for _, g := range gs {
				if err := validGroup(g); err != nil {
					return err
				}
			}
			groups += len(gs)
			granted += len(gs)
			return nil
		}
		if err := check(a.Account); err != nil {
			return err
		}
		if err := check(a.AllZones); err != nil {
			return err
		}
		for name, gs := range a.Workers {
			if !workerRe.MatchString(name) {
				return badf("worker name %q is not valid", name)
			}
			if len(gs) == 0 {
				return badf("worker %q has no permission groups", name)
			}
			resources++
			if err := check(gs); err != nil {
				return err
			}
		}
		for name, gs := range a.Zones {
			if !validZone(name) {
				return badf("zone name %q is not a lower-case DNS name", name)
			}
			if len(gs) == 0 {
				return badf("zone %q has no permission groups", name)
			}
			resources++
			if err := check(gs); err != nil {
				return err
			}
		}
		if granted == 0 {
			return badf("scope grants nothing")
		}
	}
	if groups > maxGroups {
		return badf("scope names %d permission groups; the limit is %d", groups, maxGroups)
	}
	if resources > maxResources {
		return badf("scope names %d resources; the limit is %d", resources, maxResources)
	}
	return nil
}

func canonList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, g := range in {
		g = collapse(g)
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	sort.Strings(out)
	return out
}

func canonMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = canonList(v)
	}
	return out
}

// canon returns a copy with lists sorted and deduplicated and accounts
// ordered by id. It never aliases s.
func (s Scope) canon() Scope {
	out := Scope{Minter: s.Minter}
	for _, a := range s.Accounts {
		out.Accounts = append(out.Accounts, AccountScope{
			AccountID: a.AccountID,
			Workers:   canonMap(a.Workers),
			Account:   canonList(a.Account),
			Zones:     canonMap(a.Zones),
			AllZones:  canonList(a.AllZones),
		})
	}
	sort.SliceStable(out.Accounts, func(i, j int) bool { return out.Accounts[i].AccountID < out.Accounts[j].AccountID })
	return out
}

// Canonical is the one byte form of a scope: sorted keys and lists, no
// duplicates, flat when it names one account.
func (s Scope) Canonical() []byte {
	c := s.canon()
	w := wire{Minter: c.Minter}
	if len(c.Accounts) == 1 {
		w.AccountScope = c.Accounts[0]
	} else {
		w.Accounts = c.Accounts
	}
	b, err := json.Marshal(w)
	if err != nil { // strings and string slices only; cannot fail
		panic("cfscope: canonical: " + err.Error())
	}
	return b
}

// Digest is the hex SHA-256 of Canonical.
func (s Scope) Digest() string {
	sum := sha256.Sum256(s.Canonical())
	return hex.EncodeToString(sum[:])
}

// ForProject returns the one account a project scope applies to. An account
// minter's own account is the default; a user minter must be told.
func (s Scope) ForProject(kind cfapi.Kind, minterAccount string) (string, error) {
	if len(s.Accounts) != 1 {
		return "", badf("a project scope names exactly one account")
	}
	id := s.Accounts[0].AccountID
	if kind == cfapi.KindUser {
		if id == "" {
			return "", badf("a user minter's project scope needs account_id")
		}
		return id, nil
	}
	if id == "" {
		return minterAccount, nil
	}
	if id != minterAccount {
		return "", &Error{Word: WordUnsupported, Detail: "the scope's account_id is not the minter's account"}
	}
	return id, nil
}

// ForChange returns a copy of a per-change scope with every account named.
// A change may span accounts. An account minter can mint only for its own
// account, which an account left unnamed takes; a user minter must be told
// each account.
func (s Scope) ForChange(kind cfapi.Kind, minterAccount string) (Scope, error) {
	out := s.canon()
	for i := range out.Accounts {
		a := &out.Accounts[i]
		switch {
		case kind == cfapi.KindUser && a.AccountID == "":
			return Scope{}, badf("a user minter's scope needs account_id")
		case kind == cfapi.KindUser:
		case a.AccountID == "":
			a.AccountID = minterAccount
		case a.AccountID != minterAccount:
			return Scope{}, &Error{Word: WordUnsupported, Detail: "the scope names an account that is not the minter's"}
		}
	}
	return out, nil
}

// ChangeDigest names one per-change request: its canonical scope, the minter
// and the lifetime in whole hours. A request that differs in any of the
// three is a different request.
func ChangeDigest(canonical []byte, minter string, lifetime time.Duration) string {
	sum := sha256.Sum256(fmt.Appendf(bytes.Clone(canonical), "\n%s\n%d", minter, lifetime/time.Hour))
	return hex.EncodeToString(sum[:])
}

// Refs returns every permission-group reference in s, as written, once per
// place it appears.
func (s Scope) Refs() []string {
	var out []string
	for _, a := range s.Accounts {
		out = append(out, a.Account...)
		out = append(out, a.AllZones...)
		for _, gs := range a.Workers {
			out = append(out, gs...)
		}
		for _, gs := range a.Zones {
			out = append(out, gs...)
		}
	}
	return out
}

// knownNames are the groups opgate names itself (cfapi's constants). Before
// a minter is verified there is no group list to check a reference against,
// so only these names can be taken at face value: anything else, an ID in
// particular, could be a deny-listed group in disguise.
var knownNames = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range []string{cfapi.GroupWorkersEditor, cfapi.GroupWorkersRoutesWrite, cfapi.GroupWorkersAdmin, cfapi.GroupWorkersScriptsWrite,
		cfapi.GroupZoneRead, cfapi.GroupDNSWrite, cfapi.GroupAccessAppsWrite} {
		m[Normalize(n)] = true
	}
	return m
}()

// KnownName reports whether ref is one of the group names opgate knows
// without asking Cloudflare.
func KnownName(ref string) bool { return knownNames[Normalize(ref)] }
