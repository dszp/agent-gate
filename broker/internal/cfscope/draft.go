package cfscope

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
)

// WranglerConfig is the part of a wrangler config a scope draft reads. Routes
// holds route patterns that carry no zone_name; ZoneNames holds the zone_name
// of every route that has one. Bindings are "<kind> <name>" pairs. Envs are
// the config's env sections.
type WranglerConfig struct {
	Name      string
	Routes    []string
	ZoneNames []string
	Bindings  []string
	Envs      map[string]WranglerConfig
}

// draftGroups are the permission groups a deploy needs: Editor on the Worker
// and Workers Routes Write on each routed zone. The names live in cfapi.
var draftGroups = struct{ Editor, Routes string }{cfapi.GroupWorkersEditor, cfapi.GroupWorkersRoutesWrite}

// Draft proposes the scope a deploy of w needs. It grants nothing; the notes
// are for the person reading the proposal. Routes and bindings come from the
// env section when it has any (wrangler does not inherit bindings, and an
// env's routes replace the top level's); the name is the env's own or
// "<name>-<env>".
func Draft(w WranglerConfig, env, minter string) (Scope, []string) {
	if minter == "" {
		minter = "main"
	}
	cfg := w
	name := w.Name
	if env != "" {
		e := w.Envs[env]
		cfg = WranglerConfig{Name: e.Name, Routes: e.Routes, ZoneNames: e.ZoneNames, Bindings: e.Bindings}
		if len(e.Routes)+len(e.ZoneNames) == 0 {
			cfg.Routes, cfg.ZoneNames = w.Routes, w.ZoneNames
		}
		name = e.Name
		if name == "" && w.Name != "" {
			name = w.Name + "-" + env
		}
	}
	var notes []string
	acct := AccountScope{}
	if name == "" {
		notes = append(notes, "the config has no name; add workers: {\"<worker-name>\": [\""+draftGroups.Editor+"\"]} by hand")
	} else {
		acct.Workers = map[string][]string{name: {draftGroups.Editor}}
	}
	zones := map[string]bool{}
	for _, z := range cfg.ZoneNames {
		zones[strings.ToLower(strings.TrimSpace(z))] = true
	}
	for _, p := range cfg.Routes {
		z := zoneOfPattern(p)
		if z == "" {
			notes = append(notes, fmt.Sprintf("route %q: no host to take a zone from; add its zone by hand", p))
			continue
		}
		zones[z] = true
		notes = append(notes, fmt.Sprintf("route %q: no zone_name, so the zone is guessed as %s from the last two labels of the host; set zone_name, or edit the zone, if that is wrong", p, z))
	}
	if len(zones) > 0 {
		acct.Zones = map[string][]string{}
		for z := range zones {
			acct.Zones[z] = []string{draftGroups.Routes}
		}
	}
	binds := append([]string(nil), cfg.Bindings...)
	sort.Strings(binds)
	for _, b := range binds {
		notes = append(notes, "binding "+b+": not needed to deploy; add its permission group only if the agent reads or writes it directly")
	}
	return Scope{Minter: minter, Accounts: []AccountScope{acct}}, notes
}

// zoneOfPattern is the last two labels of the host in a route pattern, or ""
// when there is no host.
func zoneOfPattern(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if i := strings.Index(p, "://"); i >= 0 {
		p = p[i+3:]
	}
	if i := strings.IndexAny(p, "/?#"); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndex(p, ":"); i >= 0 {
		p = p[:i]
	}
	p = strings.Trim(strings.TrimPrefix(p, "*."), ".")
	labels := strings.Split(p, ".")
	if p == "" || len(labels) < 2 {
		return ""
	}
	return strings.Join(labels[len(labels)-2:], ".")
}
