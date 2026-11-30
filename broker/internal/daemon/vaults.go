package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/dszp/agent-gate/broker/internal/config"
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

func (b *broker) discover(ctx context.Context, cfg *config.Config, items *config.Items) error {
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
				return err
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
	for _, key := range keys {
		vm, err := opcli.Discover(ctx, runner, map[opcli.TokenKey][]byte{key: tokens[key]})
		if err != nil {
			return err
		}
		for _, id := range vm.IDs() {
			if names.AccountVaults[key.Account] == nil {
				names.AccountVaults[key.Account] = map[string]string{}
			}
			names.AccountVaults[key.Account][id] = vm.Name(id)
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
				names.Vaults[id] = vm.Name(id)
			}
		}
	}
	if _, err := validateSensitive(cfg, items, names, b.seal.Has); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	names.Routes = routes
	if err := b.store.SetNames(names); err != nil {
		return err
	}
	b.names, b.writeRoutes = names, routes
	b.discoveryPending = ""
	return nil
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
