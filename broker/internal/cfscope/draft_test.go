package cfscope

import (
	"slices"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
)

func TestDraftWorkerAndZone(t *testing.T) {
	w := WranglerConfig{Name: "api", ZoneNames: []string{"example.com"}}
	s, notes := Draft(w, "", "main")
	a := s.Accounts[0]
	if s.Minter != "main" || !slices.Equal(a.Workers["api"], []string{cfapi.GroupWorkersEditor}) ||
		!slices.Equal(a.Zones["example.com"], []string{cfapi.GroupWorkersRoutesWrite}) {
		t.Fatalf("scope = %s", s.Canonical())
	}
	if len(notes) != 0 {
		t.Fatalf("notes = %q", notes)
	}
	if _, err := Parse(s.Canonical()); err != nil {
		t.Fatal(err)
	}
}

func TestDraftEnvName(t *testing.T) {
	w := WranglerConfig{Name: "api", Envs: map[string]WranglerConfig{"staging": {}, "prod": {Name: "api-live"}}}
	s, _ := Draft(w, "staging", "main")
	if _, ok := s.Accounts[0].Workers["api-staging"]; !ok {
		t.Fatalf("scope = %s", s.Canonical())
	}
	s, _ = Draft(w, "prod", "main")
	if _, ok := s.Accounts[0].Workers["api-live"]; !ok {
		t.Fatalf("explicit env name ignored: %s", s.Canonical())
	}
	s, _ = Draft(w, "undeclared", "host-a")
	if _, ok := s.Accounts[0].Workers["api-undeclared"]; !ok || s.Minter != "host-a" {
		t.Fatalf("scope = %s", s.Canonical())
	}
}

func TestDraftEnvRoutesNotBindings(t *testing.T) {
	w := WranglerConfig{
		Name: "api", Routes: []string{"example.com/*"}, Bindings: []string{"kv_namespaces CACHE"},
		Envs: map[string]WranglerConfig{"staging": {Routes: []string{"stage.example.net/*"}}},
	}
	s, notes := Draft(w, "staging", "main")
	if _, ok := s.Accounts[0].Zones["example.net"]; !ok || len(s.Accounts[0].Zones) != 1 {
		t.Fatalf("scope = %s", s.Canonical())
	}
	if strings.Contains(strings.Join(notes, "\n"), "CACHE") {
		t.Fatalf("top-level bindings leaked into the env: %q", notes)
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
	if len(notes) != 3 {
		t.Fatalf("want one note per guessed zone, got %q", notes)
	}
	for _, n := range notes {
		if !strings.Contains(n, "zone_name") {
			t.Errorf("note does not say why: %q", n)
		}
	}
}

func TestDraftBindingsNotes(t *testing.T) {
	w := WranglerConfig{Name: "api", Bindings: []string{"kv_namespaces CACHE", "r2_buckets FILES"}}
	_, notes := Draft(w, "", "main")
	want := "binding kv_namespaces CACHE: not needed to deploy; add its permission group only if the agent reads or writes it directly"
	if !slices.Contains(notes, want) || len(notes) != 2 {
		t.Fatalf("notes = %q", notes)
	}
}

func TestDraftNoName(t *testing.T) {
	_, notes := Draft(WranglerConfig{ZoneNames: []string{"example.com"}}, "", "")
	if len(notes) == 0 || !strings.Contains(notes[0], "name") {
		t.Fatalf("notes = %q", notes)
	}
}
