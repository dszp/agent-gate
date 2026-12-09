package cfscope

import (
	"slices"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
)

// The draft grants Workers Scripts Write on the account, never a workers
// entry, and parses with per-Worker scoping refused.
func TestDraftAccountAndZone(t *testing.T) {
	refuseWorkers = true
	t.Cleanup(func() { refuseWorkers = false })
	w := WranglerConfig{Name: "api", ZoneNames: []string{"example.com"}}
	s, notes := Draft(w, "", "main")
	a := s.Accounts[0]
	if s.Minter != "main" || len(a.Workers) != 0 || !slices.Equal(a.Account, []string{cfapi.GroupWorkersScriptsWrite}) ||
		!slices.Equal(a.Zones["example.com"], []string{cfapi.GroupWorkersRoutesWrite}) {
		t.Fatalf("scope = %s", s.Canonical())
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "every Worker in the account") {
		t.Fatalf("notes = %q", notes)
	}
	if _, err := Parse(s.Canonical()); err != nil {
		t.Fatal(err)
	}
}

// A config with no name or route still drafts the account grant; the name
// no longer matters.
func TestDraftEnvAndNoName(t *testing.T) {
	w := WranglerConfig{Name: "api", Envs: map[string]WranglerConfig{"staging": {}, "prod": {ZoneNames: []string{"example.net"}}}}
	for _, env := range []string{"", "staging", "prod"} {
		s, _ := Draft(w, env, "main")
		if len(s.Accounts[0].Workers) != 0 || !slices.Equal(s.Accounts[0].Account, []string{cfapi.GroupWorkersScriptsWrite}) {
			t.Errorf("env %q: scope = %s", env, s.Canonical())
		}
	}
	s, _ := Draft(w, "prod", "main")
	if !slices.Equal(s.Accounts[0].Zones["example.net"], []string{cfapi.GroupWorkersRoutesWrite}) {
		t.Errorf("env zone lost: %s", s.Canonical())
	}
}

func TestDraftRoutesZone(t *testing.T) {
	w := WranglerConfig{Name: "api", Routes: []string{"https://*.www.example.com/x/*", "Example.NET:8443/*", "api.example.org"}}
	s, notes := Draft(w, "", "main")
	got := s.Accounts[0].Zones
	for _, z := range []string{"example.com", "example.net", "example.org"} {
		if !slices.Equal(got[z], []string{cfapi.GroupWorkersRoutesWrite}) {
			t.Errorf("zone %s missing in %s", z, s.Canonical())
		}
	}
	if len(notes) != 4 {
		t.Fatalf("want the account note and one per guessed zone, got %q", notes)
	}
	for _, n := range notes[1:] {
		if !strings.Contains(n, "zone_name") {
			t.Errorf("note does not say why: %q", n)
		}
	}
}

func TestDraftBindingsNotes(t *testing.T) {
	w := WranglerConfig{Name: "api", Bindings: []string{"kv_namespaces CACHE", "r2_buckets FILES"}}
	_, notes := Draft(w, "", "main")
	want := "binding kv_namespaces CACHE: not needed to deploy; add its permission group only if the agent reads or writes it directly"
	if !slices.Contains(notes, want) || len(notes) != 3 {
		t.Fatalf("notes = %q", notes)
	}
}

// A D1 binding without database_id makes wrangler call the API at deploy;
// with one it needs nothing.
func TestDraftD1Notes(t *testing.T) {
	w := WranglerConfig{Name: "api", Bindings: []string{"d1_databases WITHID", "d1_databases NOID"}, D1NoID: map[string]bool{"d1_databases NOID": true}}
	_, notes := Draft(w, "", "main")
	var noID, withID string
	for _, n := range notes {
		switch {
		case strings.HasPrefix(n, "binding d1_databases NOID"):
			noID = n
		case strings.HasPrefix(n, "binding d1_databases WITHID"):
			withID = n
		}
	}
	for _, want := range []string{"database_id", "D1 Read", "account"} {
		if !strings.Contains(noID, want) {
			t.Errorf("note for the binding without database_id lacks %q: %q", want, noID)
		}
	}
	if !strings.Contains(withID, "not needed to deploy") || strings.Contains(withID, "D1 Read") {
		t.Errorf("note for the binding with database_id = %q", withID)
	}
}
