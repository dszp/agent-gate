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
	// D1NoID holds the D1 bindings ("d1_databases <name>") that name no
	// database_id; wrangler resolves those through the API at deploy.
	D1NoID map[string]bool
	Envs   map[string]WranglerConfig
}

// draftGroups are the permission groups a deploy needs: Workers Scripts Write
// on the account and Workers Routes Write on each routed zone. The names live
// in cfapi. The grant is account-wide because Cloudflare rejects the
// per-Worker policy form (see Scope.validate).
var draftGroups = struct{ Scripts, Routes string }{cfapi.GroupWorkersScriptsWrite, cfapi.GroupWorkersRoutesWrite}

// Draft proposes the scope a deploy of w needs. It grants nothing; the notes
// are for the person reading the proposal. Routes and bindings come from the
// env section when it has any (wrangler does not inherit bindings, and an
// env's routes replace the top level's).
func Draft(w WranglerConfig, env, minter string) (Scope, []string) {
	if minter == "" {
		minter = "main"
	}
	cfg := w
	if env != "" {
		e := w.Envs[env]
		cfg = WranglerConfig{Name: e.Name, Routes: e.Routes, ZoneNames: e.ZoneNames, Bindings: e.Bindings, D1NoID: e.D1NoID}
		if len(e.Routes)+len(e.ZoneNames) == 0 {
			cfg.Routes, cfg.ZoneNames = w.Routes, w.ZoneNames
		}
	}
	var notes []string
	acct := AccountScope{}
	acct.Account = []string{draftGroups.Scripts}
	notes = append(notes, "the account grant covers every Worker in the account: Cloudflare's per-Worker scoping is not usable here yet")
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
		if cfg.D1NoID[b] {
			notes = append(notes, "binding "+b+": has no database_id, so wrangler looks the database up through the API at deploy; add database_id to the config, or add \"D1 Read\" to account")
			continue
		}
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
