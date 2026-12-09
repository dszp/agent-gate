package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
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
	// changesLocked are the change IDs CFLockChange was called with.
	changesLocked []string
	lockFn        func(id string) error
	items         *config.Items
}

func newCFLive(t *testing.T) *cfLive {
	t.Helper()
	l := &cfLive{}
	l.env = newEnvWith(t, func(d *Deps) {
		l.items = d.Items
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
		d.CFLockChange = func(id string) error {
			l.changesLocked = append(l.changesLocked, id)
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
	// The approved scope shows what the pending row shows: the same lines,
	// each with the same group, resources and broad marks.
	var pend cfStateJSON
	l.json(l.do(http.MethodGet, "/api/state", nil), http.StatusOK, &pend)
	if len(pend.Pending) != 1 || pend.Pending[0].CF == nil || len(sc.Lines) != len(pend.Pending[0].CF.Lines) || len(sc.Lines) != 2 {
		t.Fatalf("scope lines = %+v, pending = %+v", sc.Lines, pend.Pending)
	}
	for i, got := range sc.Lines {
		want := pend.Pending[0].CF.Lines[i]
		if got.Group != want.Group || strings.Join(got.Resources, "|") != strings.Join(want.Resources, "|") ||
			strings.Join(got.Broad, "|") != strings.Join(want.Broad, "|") || got.Unresolved != want.Unresolved {
			t.Errorf("line %d (%s): approved %+v, pending %+v", i, want.Group, got, want)
		}
	}
	lineFor(t, sc.Lines, "Workers Editor")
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
	// A [cloudflare] section with no minter refuses the kind too, and
	// CFLock is never called.
	none := newCFLive(t)
	none.items.Cloudflare = &config.Cloudflare{}
	none.json(none.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf"}), http.StatusBadRequest, &out)
	if len(none.locked) != 0 {
		t.Fatalf("CFLock called with no minter: %v", none.locked)
	}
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

// A lock that fails is audited as failed, whatever the error type.
func TestLockCFFailureAudited(t *testing.T) {
	l := newCFLive(t)
	l.snap = cfmint.Snapshot{Tokens: []store.CFToken{{ID: "rec-1", Minter: "main", Project: "/a", Mode: "daily"}}}
	var out struct{ Error string }
	for _, err := range []error{errors.New("boom"), &cfmint.Error{Word: "unavailable", Detail: "1 token not deleted yet"}} {
		l.lockFn = func(string) error { return err }
		l.json(l.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf", "what": "rec-1"}), http.StatusBadGateway, &out)
	}
	events, _ := l.au.DecisionsSince(t0.Add(-time.Hour))
	failed := 0
	for _, e := range events {
		if e.Type == "web-lock" && e.Tier == "cf" && e.Result == "failed" {
			failed++
		}
	}
	if failed != 2 {
		t.Fatalf("%d failed web-lock events, want 2", failed)
	}
}

const (
	projectVaultID = "pppppppppppppppppppppppppp"
	sharedVaultID  = "hhhhhhhhhhhhhhhhhhhhhhhhhh"
	mixedVaultID   = "mmmmmmmmmmmmmmmmmmmmmmmmmm"
	storedItemID   = "iiiiiiiiiiiiiiiiiiiiiiiiii"
)

// storedEnv is cfEnv with stored-mode bounds and an inventory holding one
// project vault, one shared vault and one both sets reach.
func storedEnv(t *testing.T) *env {
	t.Helper()
	e := cfEnv(t, func(c *config.Cloudflare) { c.StoredDefault, c.StoredMax = 90*24*time.Hour, 180*24*time.Hour })
	proj, shared := []store.TokenRef{{Account: "example", Set: "project"}}, []store.TokenRef{{Account: "example", Set: "shared"}}
	if err := e.st.SetNames(store.NameCache{
		Vaults:        map[string]string{projectVaultID: "Deploy", sharedVaultID: "Team", mixedVaultID: "Both"},
		AccountVaults: map[string]map[string]string{"example": {projectVaultID: "Deploy", sharedVaultID: "Team", mixedVaultID: "Both"}},
		Routes: map[string]map[string][]store.TokenRef{
			projectVaultID: {"project": proj},
			sharedVaultID:  {"shared": shared},
			mixedVaultID:   {"project": proj, "shared": shared},
		},
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func storedSel(row store.Pending, vault string, days int) map[string]any {
	return map[string]any{"cf": map[string]any{row.ID: map[string]any{"mode": "stored", "digest": row.Digest, "vault": vault, "days": days}}}
}

// A scope row offers stored mode with the project vaults only, and day
// chips capped at stored_max.
func TestCFStoredPendingView(t *testing.T) {
	e := storedEnv(t)
	e.cfRow("/work/site", `{"minter":"main","workers":{"api":["Workers Editor"]}}`)
	var st struct {
		Pending []struct {
			CF *struct {
				Modes         []string                     `json:"modes"`
				ProjectVaults []struct{ ID, Label string } `json:"projectVaults"`
				Days          []struct {
					Days    int  `json:"days"`
					Default bool `json:"default"`
				} `json:"days"`
			} `json:"cf"`
		} `json:"pending"`
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &st)
	v := st.Pending[0].CF
	if !slices.Equal(v.Modes, []string{"daily", "stored"}) || len(v.ProjectVaults) != 1 || v.ProjectVaults[0].ID != projectVaultID || v.ProjectVaults[0].Label != "Deploy" {
		t.Fatalf("view = %+v", v)
	}
	var days []int
	def := 0
	for _, d := range v.Days {
		days = append(days, d.Days)
		if d.Default {
			def = d.Days
		}
	}
	if !slices.Equal(days, []int{30, 90, 180}) || def != 90 {
		t.Fatalf("days = %v, default %d", days, def)
	}

	// With no project vault, stored mode is not offered.
	if err := e.st.SetNames(store.NameCache{}); err != nil {
		t.Fatal(err)
	}
	st.Pending = nil
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &st)
	if v := st.Pending[0].CF; !slices.Equal(v.Modes, []string{"daily"}) || len(v.ProjectVaults) != 0 || len(v.Days) != 0 {
		t.Fatalf("view without project vaults = %+v", v)
	}
}

// A stored selection signs the mode, the vault and the lifetime; any vault
// outside the project set, or a lifetime past stored_max, is refused.
func TestCFStoredSelection(t *testing.T) {
	e := storedEnv(t)
	e.withPasskey()
	row := e.cfRow("/work/site", `{"minter":"main","workers":{"api":["Workers Editor"]}}`)
	var b struct {
		Payload string `json:"payload"`
		Summary []struct {
			CF *struct{ Mode, Vault, Lifetime string } `json:"cf"`
		} `json:"summary"`
	}
	e.json(e.do(http.MethodPost, "/api/begin", storedSel(row, projectVaultID, 30)), http.StatusOK, &b)
	if c := b.Summary[0].CF; c.Mode != "stored" || c.Vault != "Deploy" || c.Lifetime != "30d" {
		t.Fatalf("summary = %+v", c)
	}
	for _, want := range []string{`"mode":"stored"`, `"vault":"` + projectVaultID + `"`, fmt.Sprintf(`"lifetime_ns":%d`, int64(30*24*time.Hour))} {
		if !strings.Contains(b.Payload, want) {
			t.Errorf("payload lacks %s: %s", want, b.Payload)
		}
	}
	for name, sel := range map[string]map[string]any{
		"shared vault":   storedSel(row, sharedVaultID, 30),
		"mixed vault":    storedSel(row, mixedVaultID, 30),
		"no vault":       storedSel(row, "", 30),
		"past max":       storedSel(row, projectVaultID, 181),
		"no days":        storedSel(row, projectVaultID, 0),
		"daily w/ vault": {"cf": map[string]any{row.ID: map[string]any{"mode": "daily", "digest": row.Digest, "vault": projectVaultID}}},
	} {
		if w := e.do(http.MethodPost, "/api/begin", sel); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
}

// An approved stored scope shows its vault, lifetime, the item's ref and
// its token's end time, and flags an IP filter that no longer matches.
func TestCFStoredScopeView(t *testing.T) {
	l := newCFLive(t)
	l.items.Cloudflare.StoredDefault, l.items.Cloudflare.StoredMax = 90*24*time.Hour, 365*24*time.Hour
	if err := l.st.SetNames(store.NameCache{Vaults: map[string]string{projectVaultID: "Deploy"},
		Routes: map[string]map[string][]store.TokenRef{projectVaultID: {"project": {{Account: "example", Set: "project"}}}}}); err != nil {
		t.Fatal(err)
	}
	row := l.cfRow("/work/site", `{"minter":"main","account":["Workers Editor"]}`)
	exp := t0.Add(90 * 24 * time.Hour)
	if err := l.st.UpdateCF(func(s *store.CFState) error {
		s.Scopes = []store.CFScopeApproval{{Project: "/work/site", Minter: "main", Mode: "stored", AccountID: cfAccount, Scope: row.CFScope, Digest: row.Digest,
			Vault: projectVaultID, Lifetime: 90 * 24 * time.Hour, StoredItem: storedItemID, ApprovedAt: t0}}
		s.Tokens = []store.CFToken{{ID: "rec-s", Minter: "main", Project: "/work/site", Mode: "stored", Expires: exp, Filter: []string{"192.0.2.0/24"}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var st struct {
		Cloudflare struct {
			Tokens []struct{ ID string } `json:"tokens"`
			Scopes []struct {
				Mode, Vault, Lifetime, Item, Expires string
				FilterMismatch                       bool `json:"filterMismatch"`
			} `json:"scopes"`
		} `json:"cloudflare"`
	}
	l.json(l.do(http.MethodGet, "/api/state", nil), http.StatusOK, &st)
	sc := st.Cloudflare.Scopes[0]
	if sc.Mode != "stored" || sc.Vault != "Deploy" || sc.Lifetime != "90d" || sc.Item != "op://"+projectVaultID+"/"+storedItemID+"/credential" ||
		sc.Expires != exp.Format(time.RFC3339) || !sc.FilterMismatch {
		t.Fatalf("scope = %+v", sc)
	}
	if len(st.Cloudflare.Tokens) != 0 {
		t.Fatalf("a stored token is listed as lockable: %+v", st.Cloudflare.Tokens)
	}
}

// After an unclear item write the approval names the token to rewrite; the
// page shows that token's end, not another live one's.
func TestCFStoredScopeViewItemToken(t *testing.T) {
	l := newCFLive(t)
	l.items.Cloudflare.StoredDefault, l.items.Cloudflare.StoredMax = 90*24*time.Hour, 365*24*time.Hour
	if err := l.st.SetNames(store.NameCache{Vaults: map[string]string{projectVaultID: "Deploy"},
		Routes: map[string]map[string][]store.TokenRef{projectVaultID: {"project": {{Account: "example", Set: "project"}}}}}); err != nil {
		t.Fatal(err)
	}
	row := l.cfRow("/work/site", `{"minter":"main","account":["Workers Editor"]}`)
	want, other := t0.Add(90*24*time.Hour), t0.Add(30*24*time.Hour)
	if err := l.st.UpdateCF(func(s *store.CFState) error {
		s.Scopes = []store.CFScopeApproval{{Project: "/work/site", Minter: "main", Mode: "stored", AccountID: cfAccount, Scope: row.CFScope, Digest: row.Digest,
			Vault: projectVaultID, Lifetime: 90 * 24 * time.Hour, StoredItem: storedItemID, ApprovedAt: t0, StoredToken: "rec-new", StoredRewrite: true}}
		s.Tokens = []store.CFToken{
			{ID: "rec-new", Minter: "main", Project: "/work/site", Mode: "stored", Expires: want},
			{ID: "rec-other", Minter: "main", Project: "/work/site", Mode: "stored", Expires: other},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var st struct {
		Cloudflare struct {
			Scopes []struct{ Expires string } `json:"scopes"`
		} `json:"cloudflare"`
	}
	l.json(l.do(http.MethodGet, "/api/state", nil), http.StatusOK, &st)
	if got := st.Cloudflare.Scopes[0].Expires; got != want.Format(time.RFC3339) {
		t.Fatalf("expires %q, want %s", got, want.Format(time.RFC3339))
	}
}

// An approved change with no token yet is listed in Status with its mint
// error, and its Lock names the change: there is no token record to name.
func TestStateCloudflareUnmintedChange(t *testing.T) {
	l := newCFLive(t)
	until := t0.Add(2 * time.Hour)
	l.snap = cfmint.Snapshot{Unminted: []store.CFChange{
		{ID: "chg-1", Project: "remote:mac-dev:/p", Origin: "mac-dev", Minter: "main", Until: until,
			MintError: "mint_failed: the Cloudflare minter main is not verified: failed"},
	}}
	var st struct {
		Cloudflare *struct {
			Changes []struct {
				ID, Origin, Minter, MinterLabel, Until, Error string
			} `json:"changes"`
		} `json:"cloudflare"`
	}
	l.json(l.do(http.MethodGet, "/api/state", nil), http.StatusOK, &st)
	if st.Cloudflare == nil || len(st.Cloudflare.Changes) != 1 {
		t.Fatalf("cloudflare = %+v", st.Cloudflare)
	}
	if c := st.Cloudflare.Changes[0]; c.ID != "chg-1" || c.Origin != "mac-dev" || c.MinterLabel != "Cloudflare: main" ||
		c.Until != until.Format(time.RFC3339) || !strings.Contains(c.Error, "not verified") {
		t.Fatalf("change = %+v", c)
	}
	var out struct{ Error string }
	// Only a change the page lists may be locked by ID.
	l.json(l.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf-change", "what": "chg-2"}), http.StatusBadRequest, &out)
	l.json(l.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf-change", "what": ""}), http.StatusBadRequest, &out)
	if len(l.changesLocked) != 0 {
		t.Fatalf("CFLockChange called for an unlisted change: %v", l.changesLocked)
	}
	l.json(l.do(http.MethodPost, "/api/lock", map[string]string{"kind": "cf-change", "what": "chg-1"}), http.StatusOK, &struct{}{})
	if len(l.changesLocked) != 1 || l.changesLocked[0] != "chg-1" || len(l.locked) != 0 {
		t.Fatalf("CFLockChange calls = %v, CFLock calls = %v", l.changesLocked, l.locked)
	}
	events, _ := l.au.DecisionsSince(t0.Add(-time.Hour))
	if !slices.ContainsFunc(events, func(e audit.Event) bool { return e.Type == "web-lock" && e.Tier == "cf" && e.Detail == "change chg-1" }) {
		t.Fatalf("no web-lock event for the change: %+v", events)
	}
}
