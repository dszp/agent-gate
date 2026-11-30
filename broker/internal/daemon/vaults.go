package daemon

import (
	"context"

	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"path/filepath"
	"sort"
	"strings"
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

func (v vaults) ByID(id string) (opcli.TokenKey, bool) {
	key, ok := v.Accounts[id]
	return opcli.TokenKey{Account: key.Account, Set: key.Set}, ok
}

func (v vaults) ByName(name, account string) (string, opcli.TokenKey, error) {
	var id string
	var token opcli.TokenKey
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

func validateSensitive(cfg *config.Config, items *config.Items, names store.NameCache) error {
	for _, item := range items.Items {
		if item.Kind != "op-ref" && (item.Kind != "ssh-group" || item.Storage != "vault") {
			continue
		}
		ref, err := manifest.ParseRef(item.Ref)
		if err != nil {
			return err
		}
		key, ok := (vaults{names}).ByID(ref.Vault)
		if !ok || key.Set != "sensitive" || tokenName(cfg, key) == "" {
			return fmt.Errorf("item %q: vault must route to an enrolled sensitive set", item.Name)
		}
	}
	return nil
}

func sameItem(a, b string) bool {
	r1, err1 := manifest.ParseRef(a)
	r2, err2 := manifest.ParseRef(b)
	return err1 == nil && err2 == nil && r1.Vault == r2.Vault && r1.Item == r2.Item
}

func (b *broker) runner(cfg *config.Config) opcli.Runner {
	return opcli.Runner{Bin: cfg.OpBin, Timeout: 10 * time.Second, Home: filepath.Join(b.stateDir, "ophome")}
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

	names := store.NameCache{Vaults: map[string]string{}, Accounts: map[string]store.TokenRef{}, Items: map[string]string{}, SensitiveVaults: map[string]bool{}}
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
	if err := validateSensitive(cfg, items, names); err != nil {
		return err
	}
	refs := map[string]bool{}
	for _, p := range b.store.Pending() {
		refs[p.Ref] = true
	}
	for _, a := range b.store.Approvals() {
		refs[a.Ref] = true
	}
	for _, item := range items.Items {
		if item.Kind == "op-ref" {
			refs[item.Ref] = true
		}
	}
	for s := range refs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		ref, err := manifest.ParseRef(s)
		if err != nil {
			continue
		}
		key, ok := (vaults{names}).ByID(ref.Vault)
		if !ok {
			_, key, err = (vaults{names}).ByName(ref.Vault, "")
			if err != nil {
				continue
			}
		}
		_, item, field, err := runner.Describe(ctx, tokens[key], ref)
		if err == nil {
			display := item
			if field != "" {
				display += " / " + field
			}
			names.Items[strings.TrimPrefix(s, "op://")] = display
		} else if cached := b.names.Items[strings.TrimPrefix(s, "op://")]; cached != "" {
			names.Items[strings.TrimPrefix(s, "op://")] = cached
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for name, item := range items.Items {
		if item.Kind != "ssh-group" || item.Storage != "vault" {
			continue
		}
		ref, _ := manifest.ParseRef(item.Ref)
		key, _ := (vaults{names}).ByID(ref.Vault)
		data, err := runner.Read(ctx, tokens[key], item.Ref)
		if err != nil {
			return fmt.Errorf("SSH group %q: cannot read vault key", name)
		}
		signer, err := ssh.ParsePrivateKey(data)
		clear(data)
		if err != nil {
			return fmt.Errorf("SSH group %q: cannot parse vault key", name)
		}
		if err := b.writeSSHKey(name, ssh.MarshalAuthorizedKey(signer.PublicKey())); err != nil {
			return err
		}
	}
	if err := b.store.SetNames(names); err != nil {
		return err
	}
	b.names, b.writeRoutes = names, routes
	return nil
}
