package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// vaults adapts the non-secret projection of opcli.VaultMap to policy.Vaults.
// The same routing is available while locked and across restarts.
type vaults struct{ store.NameCache }

type accountVaults struct {
	vaults
	account string
	routes  map[string]map[string][]store.TokenRef
}

func (v vaults) ByID(id string) (opcli.TokenKey, bool) {
	key, ok := v.Accounts[id]
	return opcli.TokenKey{Account: key.Account, Set: key.Set}, ok
}

func (v accountVaults) ByID(id string) (opcli.TokenKey, bool) {
	if v.account == "" {
		return v.vaults.ByID(id)
	}
	// Matches discovery's sorted set order.
	for _, set := range []string{"project", "sensitive", "shared"} {
		for _, r := range v.routes[id][set] {
			if r.Account == v.account {
				return opcli.TokenKey{Account: r.Account, Set: r.Set}, true
			}
		}
	}
	key, ok := v.vaults.ByID(id)
	return key, ok && key.Account == v.account
}

func (v vaults) ByName(name, account string) (string, opcli.TokenKey, error) {
	return (accountVaults{vaults: v, account: account}).ByName(name, account)
}

func (v accountVaults) ByName(name, account string) (string, opcli.TokenKey, error) {
	var id string
	var token opcli.TokenKey
	for a, vaults := range v.AccountVaults {
		if account != "" && account != a {
			continue
		}
		for candidate, label := range vaults {
			if label != name {
				continue
			}
			if id != "" {
				return "", opcli.TokenKey{}, opcli.ErrAmbiguous
			}
			key, ok := (accountVaults{v.vaults, a, v.routes}).ByID(candidate)
			if ok {
				id, token = candidate, key
			}
		}
	}
	if v.AccountVaults == nil {
		for candidate, label := range v.Vaults {
			key, ok := v.ByID(candidate)
			if !ok || label != name || (account != "" && key.Account != account) {
				continue
			}
			if id != "" {
				return "", opcli.TokenKey{}, opcli.ErrAmbiguous
			}
			id, token = candidate, key
		}
	}
	if id == "" {
		return "", opcli.TokenKey{}, opcli.ErrNotFound
	}
	return id, token, nil
}

func tokenName(cfg *config.Config, k opcli.TokenKey) string {
	for _, account := range cfg.Accounts {
		if account.Name == k.Account {
			return account.Sets[k.Set]
		}
	}
	return ""
}

// validateSensitive checks that every sensitive item routes to an enrolled
// sensitive set. A vault missing from the inventory while a configured
// sensitive token is not yet enrolled is pending, not an error: enrolment
// order must not matter. has reports whether a sealed value exists.
func validateSensitive(cfg *config.Config, items *config.Items, names store.NameCache, has func(string) bool) (pending []string, err error) {
	var missing []string
	for _, a := range cfg.Accounts {
		if name := a.Sets["sensitive"]; name != "" && !has(name) {
			missing = append(missing, "pending: token for set "+a.Name+"/sensitive not enrolled")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(items.Items)) {
		item := items.Items[name]
		if item.Kind != "op-ref" && (item.Kind != "ssh-group" || item.Storage != "vault") {
			continue
		}
		ref, err := manifest.ParseRef(item.Ref)
		if err != nil {
			return nil, err
		}
		key, ok := (vaults{names}).ByID(ref.Vault)
		if !ok && len(missing) > 0 {
			pending = missing
			continue
		}
		if !ok || key.Set != "sensitive" || tokenName(cfg, key) == "" {
			return nil, fmt.Errorf("item %q: vault must route to an enrolled sensitive set", item.Name)
		}
	}
	return pending, nil
}

func sameItem(a, b string) bool {
	r1, err1 := manifest.ParseRef(a)
	r2, err2 := manifest.ParseRef(b)
	return err1 == nil && err2 == nil && r1.Vault == r2.Vault && r1.Item == r2.Item
}

func (b *broker) runner(cfg *config.Config) opcli.Runner {
	return opcli.Runner{Trusted: b.pinOpBin, Bin: cfg.OpBin, Timeout: 10 * time.Second, Home: filepath.Join(b.stateDir, "ophome")}
}

// discover refreshes the vault inventory; per-token failures are kept as
// pending setup (see discoverTokens).
func (b *broker) discover(ctx context.Context, cfg *config.Config, items *config.Items) error {
	_, err := b.discoverTokens(ctx, cfg, items)
	return err
}

// discoverTokens lists every enrolled token's vaults, distinct tokens
// concurrently. A token whose listing fails keeps its previous inventory and
// is named in pendingSetup and the audit log, so one revoked token or a
// 1Password outage does not block unlocks that other tokens serve. It
// returns the tokens that failed; the error is for a sealed-store failure,
// an inventory that fails validation, or the budget running out.
func (b *broker) discoverTokens(ctx context.Context, cfg *config.Config, items *config.Items) ([]opcli.TokenKey, error) {
	tokens := map[opcli.TokenKey][]byte{}
	defer func() {
		for _, t := range tokens {
			clear(t)
		}
	}()
	for _, a := range cfg.Accounts {
		for set, name := range a.Sets {
			t, err := b.seal.Get(name)
			if errors.Is(err, seal.ErrNotFound) {
				continue // a configured token can be enrolled later
			}
			if err != nil {
				return nil, err
			}
			tokens[opcli.TokenKey{Account: a.Name, Set: set}] = t
		}
	}

	names := store.NameCache{AccountVaults: map[string]map[string]string{}, Vaults: map[string]string{}, Accounts: map[string]store.TokenRef{}, SensitiveVaults: map[string]bool{}}
	routes := map[string]map[string][]store.TokenRef{}
	keys := make([]opcli.TokenKey, 0, len(tokens))
	for key := range tokens {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Account != keys[j].Account {
			return keys[i].Account < keys[j].Account
		}
		return keys[i].Set < keys[j].Set
	})
	runner := b.runner(cfg)
	vms := make([]*opcli.VaultMap, len(keys))
	errs := make([]error, len(keys))
	eachBounded(len(keys), func(i int) {
		vms[i], errs[i] = opcli.Discover(ctx, runner, map[opcli.TokenKey][]byte{keys[i]: tokens[keys[i]]})
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	add := func(key opcli.TokenKey, id, name string) {
		if names.AccountVaults[key.Account] == nil {
			names.AccountVaults[key.Account] = map[string]string{}
		}
		names.AccountVaults[key.Account][id] = name
		k := store.TokenRef{Account: key.Account, Set: key.Set}
		if routes[id] == nil {
			routes[id] = map[string][]store.TokenRef{}
		}
		routes[id][key.Set] = append(routes[id][key.Set], k)
		if key.Set == "sensitive" {
			names.SensitiveVaults[id] = true
		}
		if _, seen := names.Accounts[id]; !seen {
			names.Accounts[id] = k
			names.Vaults[id] = name
		}
	}
	var failed []opcli.TokenKey
	var failures []string
	sensitiveFailed := false
	for i, key := range keys {
		if errs[i] != nil {
			failed = append(failed, key)
			failures = append(failures, key.Account+"/"+key.Set+" ("+errs[i].Error()+")")
			b.log(audit.Event{Type: "vault-discovery", Result: "failed", Account: key.Account, Detail: key.Set})
			previous := b.previousVaults(key)
			for _, id := range previous {
				name := b.names.AccountVaults[key.Account][id]
				if name == "" {
					name = b.names.Vaults[id]
				}
				add(key, id, name)
			}
			if key.Set == "sensitive" {
				sensitiveFailed = true
				if len(previous) == 0 && !slices.Contains(names.SensitiveUnknown, key.Account) {
					names.SensitiveUnknown = append(names.SensitiveUnknown, key.Account)
				}
			}
			continue
		}
		for _, id := range vms[i].IDs() {
			add(key, id, vms[i].Name(id))
		}
	}
	if sensitiveFailed {
		// Fail closed: a vault never stops being sensitive because a listing
		// failed, whichever token's entry it came from.
		for id, sensitive := range b.names.SensitiveVaults {
			if sensitive {
				names.SensitiveVaults[id] = true
			}
		}
		// A vault of that account seen for the first time now may be one
		// the failed sensitive token would have listed; it counts as
		// sensitive (served by no non-sensitive route) until a listing
		// succeeds.
		for _, key := range failed {
			if key.Set != "sensitive" {
				continue
			}
			known := map[string]bool{}
			for id := range b.names.AccountVaults[key.Account] {
				known[id] = true
			}
			for id, r := range b.names.Accounts {
				if r.Account == key.Account {
					known[id] = true
				}
			}
			for id := range names.AccountVaults[key.Account] {
				if !known[id] {
					names.SensitiveVaults[id] = true
				}
			}
		}
	}
	if _, err := validateSensitive(cfg, items, names, b.seal.Has); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	names.Routes = routes
	if err := b.store.SetNames(names); err != nil {
		return nil, err
	}
	b.names, b.writeRoutes = names, routes
	b.discoveryPending = ""
	if len(failures) > 0 {
		b.discoveryPending = "pending: vault discovery failed for " + strings.Join(failures, ", ") + "; the previous inventory for those tokens is kept and discovery runs again at the next unlock"
	}
	for _, account := range names.SensitiveUnknown {
		b.discoveryPending += "\npending: sensitive vaults of account " + account + " are unknown (no earlier inventory); its vaults are not served and daily arm and open access are refused until discovery succeeds"
	}
	b.discoveryPending = strings.TrimPrefix(b.discoveryPending, "\n")
	b.routesChanged()
	return failed, nil
}

// previousVaults lists the vaults key routed in the last saved inventory:
// the live routes, else the persisted ones, else the first-route table;
// for a sensitive token, also every vault of its account recorded as
// sensitive. It needs b.mu.
func (b *broker) previousVaults(key opcli.TokenKey) []string {
	ref := store.TokenRef{Account: key.Account, Set: key.Set}
	seen := map[string]bool{}
	routes := b.writeRoutes
	if routes == nil {
		routes = b.names.Routes
	}
	for id, bySet := range routes {
		if slices.Contains(bySet[key.Set], ref) {
			seen[id] = true
		}
	}
	for id, r := range b.names.Accounts {
		if r == ref {
			seen[id] = true
		}
	}
	if key.Set == "sensitive" {
		for id := range b.names.AccountVaults[key.Account] {
			if b.names.SensitiveVaults[id] {
				seen[id] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// sensitiveUnknown reports whether account's sensitive vaults could not be
// classified (see store.NameCache.SensitiveUnknown). It needs b.mu.
func (b *broker) sensitiveUnknown(account string) bool {
	return slices.Contains(b.names.SensitiveUnknown, account)
}

// unlockNeedsDiscovery reports whether an unlock activates anything that
// reads 1Password: a tier, an op-ref item or a vault-backed SSH group. A
// selection of locally sealed SSH groups only does not.
func unlockNeedsDiscovery(u *grants.Unlock, items *config.Items) bool {
	if u.Arm > 0 || u.Open > 0 || len(u.RemoteOpen) > 0 {
		return true
	}
	for name := range u.Items {
		it := items.Items[name]
		if it.Kind == "op-ref" || (it.Kind == "ssh-group" && it.Storage == "vault") {
			return true
		}
	}
	return false
}

// pendingSetup lists what a status reader must still do before every
// configured item can be served.
func (b *broker) pendingSetup() []string {
	// Every configured token that is not enrolled is listed, whatever the
	// persisted inventory still routes: a sealed/ reset keeps the routes.
	var pending []string
	for _, a := range b.cfg.Accounts {
		for _, set := range slices.Sorted(maps.Keys(a.Sets)) {
			if name := a.Sets[set]; name != "" && !b.seal.Has(name) {
				pending = append(pending, "pending: token for set "+a.Name+"/"+set+" not enrolled")
			}
		}
	}
	if _, err := validateSensitive(b.cfg, b.items, b.names, b.seal.Has); err != nil {
		pending = append(pending, "pending: "+err.Error())
	}
	if b.discoveryPending != "" {
		pending = append(pending, b.discoveryPending)
	}
	return pending
}
