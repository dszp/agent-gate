package opcli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// TokenKey identifies one service-account token: the 1Password account and the
// token set (for example read-only vs read-write) within it.
type TokenKey struct {
	Account, Set string
}

var (
	// ErrAmbiguous means a vault name is visible to more than one token.
	ErrAmbiguous = errors.New("vault name matches more than one token")
	// ErrNotFound means no token can see a vault by that name.
	ErrNotFound = errors.New("vault not found")
	// ErrUnusableID means 1Password returned a vault, item or field ID that
	// cannot be written into an op:// reference.
	ErrUnusableID = errors.New("1Password returned an ID that cannot be used in a reference")
	// ErrNotPinned means a field with the ref's ID exists but in a section
	// the ref does not name. It is not an absence: the ref's requested form
	// can still resolve to the field's canonical ref.
	ErrNotPinned = errors.New("the field is in a section the reference does not name")
)

type vaultEntry struct {
	key  TokenKey
	name string
}

// VaultMap records which token can see which vault.
type VaultMap struct {
	byID   map[string]vaultEntry
	byName map[string][]TokenKey
}

// Discover runs `op vault list` once per token. Tokens are visited in
// (Account, Set) order so the result is deterministic. A vault ID visible to
// several tokens belongs to the first one visited; later sightings are
// ignored entirely (they add no name entry either).
func Discover(ctx context.Context, r Runner, tokens map[TokenKey][]byte) (*VaultMap, error) {
	keys := make([]TokenKey, 0, len(tokens))
	for k := range tokens {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Account != keys[j].Account {
			return keys[i].Account < keys[j].Account
		}
		return keys[i].Set < keys[j].Set
	})
	m := &VaultMap{byID: map[string]vaultEntry{}, byName: map[string][]TokenKey{}}
	for _, k := range keys {
		out, err := r.Run(ctx, tokens[k], []string{"vault", "list", "--format", "json"}, nil)
		if err != nil {
			return nil, fmt.Errorf("discover %s/%s: %w", k.Account, k.Set, err)
		}
		var vs []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if json.Unmarshal(out, &vs) != nil {
			return nil, fmt.Errorf("discover %s/%s: unparseable vault list", k.Account, k.Set)
		}
		for _, v := range vs {
			if v.ID == "" {
				continue
			}
			if _, dup := m.byID[v.ID]; dup {
				continue
			}
			m.byID[v.ID] = vaultEntry{key: k, name: v.Name}
			if ks := m.byName[v.Name]; len(ks) == 0 || ks[len(ks)-1] != k {
				m.byName[v.Name] = append(ks, k)
			}
		}
	}
	return m, nil
}

// ByID returns the token that owns a vault.
func (m *VaultMap) ByID(vaultID string) (TokenKey, bool) {
	e, ok := m.byID[vaultID]
	return e.key, ok
}

// ByName matches the vault name exactly (case-sensitive).
func (m *VaultMap) ByName(name string) (TokenKey, error) {
	switch ks := m.byName[name]; len(ks) {
	case 0:
		return TokenKey{}, fmt.Errorf("%w: %q", ErrNotFound, name)
	case 1:
		return ks[0], nil
	}
	return TokenKey{}, fmt.Errorf("%w: %q", ErrAmbiguous, name)
}

// Name returns the vault's display name, or "" if the ID is unknown.
func (m *VaultMap) Name(vaultID string) string { return m.byID[vaultID].name }

// IDs returns every known vault ID, sorted.
func (m *VaultMap) IDs() []string {
	ids := make([]string, 0, len(m.byID))
	for id := range m.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
