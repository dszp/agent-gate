package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// cfLive is a Cloudflare-aware page whose live tokens and lock calls the
// test controls.
type cfLive struct {
	*env
	snap   cfmint.Snapshot
	locked []string
	lockFn func(id string) error
}

func newCFLive(t *testing.T) *cfLive {
	t.Helper()
	l := &cfLive{}
	l.env = newEnvWith(t, func(d *Deps) {
		d.Items.Cloudflare = &config.Cloudflare{HostLabel: "host-a", Minters: map[string]config.CFMinter{
			"main":  {Name: "main", Kind: "account", Label: "Cloudflare: main", AccountID: cfAccount},
			"other": {Name: "other", Kind: "user", Label: "Cloudflare: user"},
		}}
		d.Cloudflare = func() cfmint.Snapshot { return l.snap }
		d.CFLock = func(id string) error {
			l.locked = append(l.locked, id)
			if l.lockFn != nil {
				return l.lockFn(id)
			}
			return nil
		}
	})
	return l
}

// A page with no minter has no cloudflare key at all.
func TestStateCloudflareAbsent(t *testing.T) {
	e := newEnv(t)
	var raw map[string]json.RawMessage
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &raw)
	if _, ok := raw["cloudflare"]; ok {
		t.Fatalf("cloudflare key present with no minter: %s", raw["cloudflare"])
	}
	// Items configure Cloudflare but the daemon wires nothing: still absent.
	e = newEnvWith(t, func(d *Deps) { d.Items.Cloudflare = &config.Cloudflare{} })
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &raw)
	if _, ok := raw["cloudflare"]; ok {
		t.Fatal("cloudflare key present with no minters configured")
	}
}

type cfStateJSON struct {
	Cloudflare *struct {
		Tokens []struct {
			ID, Kind, Title, Origin, Minter, MinterLabel string
			Expires                                      string `json:"expires"`
		} `json:"tokens"`
		Minters []struct {
			Name, Label, Kind, Status, LastError string
			Expires                              string `json:"expires"`
		} `json:"minters"`
		Scopes []struct {
			Project, Title, Origin, Minter, MinterLabel, Mode, Account string
			Lines                                                      []cfLineJSON `json:"lines"`
		} `json:"scopes"`
		AwaitingCleanup int `json:"awaitingCleanup"`
	} `json:"cloudflare"`
	Pending []struct {
		ID string `json:"id"`
		CF *struct {
			Lines   []cfLineJSON `json:"lines"`
			Problem string       `json:"problem"`
		} `json:"cf"`
	} `json:"pending"`
}

func TestStateCloudflareView(t *testing.T) {
	l := newCFLive(t)
	exp := t0.Add(3 * time.Hour)
	scope := `{"minter":"main","workers":{"api":["pg-workers-editor"]},"account":["Workers Editor"],"zones":{"example.test":["Workers Routes Write"]}}`
	row := l.cfRow("/work/site", scope)
	if err := l.st.UpdateCF(func(s *store.CFState) error {
		s.Minters = map[string]store.CFMinterStatus{
			"main": {Status: "active", Expires: t0.Add(90 * 24 * time.Hour), Groups: []store.CFGroup{
				{ID: "pg-workers-editor", Name: "Workers Editor", Scopes: []string{"com.cloudflare.api.account"}},
				{ID: "pg-workers-routes-write", Name: "Workers Routes Write", Scopes: []string{"com.cloudflare.api.account.zone"}},
			}},
			"other": {Status: "failed", LastError: "token expired"},
		}
		s.Scopes = []store.CFScopeApproval{{Project: "/work/site", Minter: "main", Mode: "daily", AccountID: cfAccount, Scope: row.CFScope, Digest: row.Digest}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	l.snap = cfmint.Snapshot{
		Minters: l.st.CF().Minters,
		Tokens: []store.CFToken{
			{ID: "rec-1", Minter: "main", Project: "/work/site", Mode: "daily", Expires: exp},
			{ID: "rec-2", Minter: "main", Project: "remote:mac-dev:/p", Origin: "mac-dev", Change: "chg-1", Mode: "change", Expires: exp},
		},
		AwaitingCleanup: 2,
	}
	var st cfStateJSON
	w := l.do(http.MethodGet, "/api/state", nil)
	l.json(w, http.StatusOK, &st)
	cf := st.Cloudflare
	if cf == nil || len(cf.Tokens) != 2 || len(cf.Minters) != 2 || len(cf.Scopes) != 1 || cf.AwaitingCleanup != 2 {
		t.Fatalf("cloudflare = %+v", cf)
	}
	if k := cf.Tokens[0]; k.ID != "rec-1" || k.Kind != "daily" || k.Title != "/work/site" || k.MinterLabel != "Cloudflare: main" || k.Expires != exp.Format(time.RFC3339) {
		t.Fatalf("daily token = %+v", k)
	}
	if k := cf.Tokens[1]; k.Kind != "change" || k.Title != "chg-1" || k.Origin != "mac-dev" {
		t.Fatalf("change token = %+v", k)
	}
	if m := cf.Minters[0]; m.Name != "main" || m.Label != "Cloudflare: main" || m.Kind != "account" || m.Status != "active" || m.LastError != "" || m.Expires == "" {
		t.Fatalf("minter main = %+v", m)
	}
	if m := cf.Minters[1]; m.Name != "other" || m.Status != "failed" || m.LastError != "token expired" {
		t.Fatalf("minter other = %+v", m)
	}
	sc := cf.Scopes[0]
	if sc.Project != "/work/site" || sc.Mode != "daily" || sc.MinterLabel != "Cloudflare: main" || sc.Account != cfAccount {
		t.Fatalf("scope = %+v", sc)
	}
	lineFor(t, sc.Lines, "Workers Editor")
	// The approved scope shows what the pending row shows: the same lines.
	if len(sc.Lines) != 2 {
		t.Fatalf("scope lines = %+v", sc.Lines)
	}
	// No token value or minter secret exists in the state to leak, but the
	// state must not carry anything shaped like one either.
	for _, bad := range []string{"CLOUDFLARE_API_TOKEN", "Bearer"} {
		if strings.Contains(w.Body.String(), bad) {
			t.Errorf("state contains %q", bad)
		}
	}
}

// An approved scope with a group the minter no longer reports is shown with
// the line flagged, not dropped.
func TestStateCloudflareScopeUnresolvedFlagged(t *testing.T) {
	l := newCFLive(t)
	row := l.cfRow("/work/site", `{"minter":"main","account":["Workers Editor"]}`)
	if err := l.st.UpdateCF(func(s *store.CFState) error {
		s.Minters = map[string]store.CFMinterStatus{"main": {Status: "active", Groups: []store.CFGroup{{ID: "pg-other", Name: "Other", Scopes: []string{"com.cloudflare.api.account"}}}}}
		s.Scopes = []store.CFScopeApproval{{Project: "/work/site", Minter: "main", Mode: "daily", Scope: row.CFScope, Digest: row.Digest}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var st cfStateJSON
	l.json(l.do(http.MethodGet, "/api/state", nil), http.StatusOK, &st)
	if got := st.Cloudflare.Scopes[0].Lines; len(got) != 1 || !got[0].Unresolved {
		t.Fatalf("lines = %+v", got)
	}
	if p := st.Pending[0]; p.CF == nil || p.CF.Problem == "" {
		t.Fatalf("the pending row is approvable with an unresolved group: %+v", p)
	}
}

func TestLockCFRecord(t *testing.T) {
	l := newCFLive(t)
	l.snap = cfmint.Snapshot{Tokens: []store.CFToken{
		{ID: "rec-1", Minter: "main", Project: "/a", Mode: "daily"},
		{ID: "rec-2", Minter: "main", Project: "/b", Mode: "daily"},
	}}
	l.json(l.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf", "what": "rec-2"}), http.StatusOK, &struct{}{})
	if len(l.locked) != 1 || l.locked[0] != "rec-2" {
		t.Fatalf("CFLock calls = %v", l.locked)
	}
	// Empty is every Cloudflare token.
	l.json(l.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf"}), http.StatusOK, &struct{}{})
	if len(l.locked) != 2 || l.locked[1] != "" {
		t.Fatalf("CFLock calls = %v", l.locked)
	}
	events, _ := l.au.DecisionsSince(t0.Add(-time.Hour))
	var n int
	for _, e := range events {
		if e.Type == "web-lock" && e.Tier == "cf" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d web-lock events with tier cf", n)
	}
}

func TestLockCFUnknownRecord(t *testing.T) {
	l := newCFLive(t)
	l.snap = cfmint.Snapshot{Tokens: []store.CFToken{{ID: "rec-1", Minter: "main", Project: "/a", Mode: "daily"}}}
	var out struct{ Error string }
	l.json(l.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf", "what": "nope"}), http.StatusBadRequest, &out)
	if len(l.locked) != 0 {
		t.Fatalf("CFLock called for an unknown record: %v", l.locked)
	}
	// A broker that says not_found (the record ended meanwhile) is also 400.
	l.lockFn = func(string) error { return &cfmint.Error{Word: "not_found", Detail: "no Cloudflare token rec-1"} }
	l.json(l.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf", "what": "rec-1"}), http.StatusBadRequest, &out)
	// A page with no Cloudflare refuses the kind.
	e := newEnv(t)
	e.json(e.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf"}), http.StatusBadRequest, &out)
}

// Change rows offer whole-hour lifetimes only: a 30-minute chip would send
// Hours: 0 and be refused.
func TestChangeChipsWholeHours(t *testing.T) {
	for _, tc := range []struct {
		def, max time.Duration
		want     []string
	}{
		{2 * time.Hour, 12 * time.Hour, []string{"1h", "2h", "4h", "8h", "12h"}},
		{time.Hour, 2 * time.Hour, []string{"1h", "2h"}},
	} {
		var got []string
		for _, c := range changeChips(tc.def, tc.max) {
			got = append(got, c.Value)
			if c.Value == "30m" {
				t.Fatal("30-minute chip")
			}
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("changeChips(%v, %v) = %v, want %v", tc.def, tc.max, got, tc.want)
		}
	}
}
