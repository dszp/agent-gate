package cfscope

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
)

// DenyEntry is a permission group a minted token never holds. ID is empty
// until the owner probe records it; the name always applies.
type DenyEntry struct{ Name, ID string }

// Builtin is the deny list. It starts as a copy of cfapi's names, so neither
// package can change the other's slice.
var Builtin = func() []DenyEntry {
	out := make([]DenyEntry, 0, len(cfapi.BuiltinDenyNames))
	for _, n := range cfapi.BuiltinDenyNames {
		out = append(out, DenyEntry{Name: n})
	}
	return out
}()

// builtinSnap is a private snapshot of the built-in names, so DeniedByName
// and NewDenier hold even if the exported slices are changed after start-up.
var builtinSnap = func() []string {
	return append([]string(nil), cfapi.BuiltinDenyNames...)
}()

var builtinNames = func() []string {
	out := make([]string, 0, len(builtinSnap))
	for _, n := range builtinSnap {
		out = append(out, Normalize(n))
	}
	return out
}()

// Normalize trims, collapses inner whitespace and lower-cases, so a group is
// compared the same way however it was spelled.
func Normalize(group string) string {
	return strings.ToLower(strings.Join(strings.Fields(group), " "))
}

// DeniedByName reports whether a group name is on the built-in list or in
// extra. Extra only adds.
func DeniedByName(group string, extra []string) bool {
	n := Normalize(group)
	if n == "" {
		return false
	}
	for _, b := range builtinNames {
		if n == b {
			return true
		}
	}
	for _, x := range extra {
		if Normalize(x) == n {
			return true
		}
	}
	return false
}

// Denier matches by ID as well as by name, using the minter's permission
// groups. Build it with NewDenier.
type Denier struct {
	ids   map[string]bool // lower-case group IDs
	names map[string]bool // normalised names
}

// NewDenier builds a Denier from the groups the minter's permission_groups
// listing offers; kind is the minter's. Every built-in that exists for that
// kind, and every extra entry, must match a group, by name or ID; one that
// does not is an error naming it, because a deny entry that matches nothing
// can't be trusted to catch anything. A user-level built-in is not in an
// account minter's listing, and (an assumption pending the owner probe)
// Cloudflare cannot put a group the listing does not offer on its tokens:
// for an account minter whose listing offers no user-level group at all, it
// needs no match, and stays denied by name.
func NewDenier(groups []cfapi.PermissionGroup, extra []string, kind cfapi.Kind) (*Denier, error) {
	d := &Denier{ids: map[string]bool{}, names: map[string]bool{}}
	byName := map[string][]cfapi.PermissionGroup{}
	byID := map[string]cfapi.PermissionGroup{}
	for _, g := range groups {
		byName[Normalize(g.Name)] = append(byName[Normalize(g.Name)], g)
		byID[strings.ToLower(g.ID)] = g
	}
	add := func(g cfapi.PermissionGroup) {
		d.ids[strings.ToLower(g.ID)] = true
		d.names[Normalize(g.Name)] = true
	}
	match := func(label, name, id string) error {
		hit := false
		if n := Normalize(name); n != "" {
			for _, g := range byName[n] {
				add(g)
				hit = true
			}
			d.names[n] = true
		}
		if id != "" {
			if g, ok := byID[strings.ToLower(strings.TrimSpace(id))]; ok {
				add(g)
				hit = true
			}
			d.ids[strings.ToLower(strings.TrimSpace(id))] = true
		}
		if !hit {
			return fmt.Errorf("deny-list entry %q matches no permission group", label)
		}
		return nil
	}
	// The leniency holds only for a listing with no user-level group at
	// all: one that offers any is checked strictly, so a renamed user-level
	// built-in there fails closed instead of slipping past by ID.
	lenient := kind == cfapi.KindAccount && !slices.ContainsFunc(groups, func(g cfapi.PermissionGroup) bool {
		return slices.Contains(g.Scopes, cfapi.ScopeUser)
	})
	for _, n := range builtinSnap {
		if err := match(n, n, ""); err != nil && !(lenient && cfapi.BuiltinUserLevel(n)) {
			return nil, err
		}
	}
	// IDs recorded in Builtin only add; shrinking Builtin removes nothing.
	for _, e := range Builtin {
		if e.ID != "" {
			if err := match(e.ID, "", e.ID); err != nil && !(lenient && cfapi.BuiltinUserLevel(e.Name)) {
				return nil, err
			}
		}
	}
	for _, x := range extra {
		if strings.TrimSpace(x) == "" {
			continue
		}
		// An extra is a name or an ID; either may match.
		if g, ok := byID[strings.ToLower(strings.TrimSpace(x))]; ok {
			add(g)
			continue
		}
		if err := match(x, x, ""); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// Denied reports whether g is on the list, by ID or by name.
func (d *Denier) Denied(g cfapi.PermissionGroup) bool {
	return d.ids[strings.ToLower(strings.TrimSpace(g.ID))] || d.names[Normalize(g.Name)]
}

// DeniedRef reports whether a reference as a caller wrote it, a name or an
// ID, is on the list. It needs no lookup, so it can refuse a scope before
// anything is queued.
func (d *Denier) DeniedRef(ref string) bool {
	if strings.TrimSpace(ref) == "" {
		return false
	}
	return d.ids[strings.ToLower(strings.TrimSpace(ref))] || d.names[Normalize(ref)]
}
