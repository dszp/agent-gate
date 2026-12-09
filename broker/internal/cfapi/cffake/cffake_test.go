package cffake_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
)

const acct = "0123456789abcdef0123456789abcdef"

type env struct {
	s *cffake.Server
	c cfapi.Client
}

func setup(t *testing.T) env {
	s := cffake.New(t)
	return env{s, cfapi.NewHTTP(s.URL(), nil)}
}

func (e env) minter(t *testing.T, groups ...string) cfapi.Minter {
	t.Helper()
	return cfapi.Minter{Name: "main", Kind: cfapi.KindAccount, AccountID: acct, Token: []byte(e.s.AddMinter(cfapi.KindAccount, acct, groups...))}
}

func (e env) policy(t *testing.T, m cfapi.Minter, resource string, names ...string) cfapi.Policy {
	t.Helper()
	gs, err := e.c.PermissionGroups(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	var refs []cfapi.GroupRef
	for _, n := range names {
		found := false
		for _, g := range gs {
			if g.Name == n {
				refs = append(refs, cfapi.GroupRef{ID: g.ID})
				found = true
			}
		}
		if !found {
			t.Fatalf("no group %q", n)
		}
	}
	return cfapi.Policy{Effect: "allow", PermissionGroups: refs, Resources: map[string]any{resource: "*"}}
}

func status(err error) int {
	var ae *cfapi.APIError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

func TestSubsetRule(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	m := e.minter(t, cfapi.GroupDNSWrite)
	acctKey := "com.cloudflare.api.account." + acct

	_, err := e.c.Create(ctx, m, cfapi.TokenSpec{Name: "x", Policies: []cfapi.Policy{e.policy(t, m, acctKey, cfapi.GroupWorkersRoutesWrite)}})
	if status(err) != 403 {
		t.Fatalf("create with a group the minter lacks = %v, want 403", err)
	}
	ok, err := e.c.Create(ctx, m, cfapi.TokenSpec{Name: "x", Policies: []cfapi.Policy{e.policy(t, m, acctKey, cfapi.GroupDNSWrite)}})
	if err != nil {
		t.Fatalf("create with a held group: %v", err)
	}
	err = e.c.Update(ctx, m, ok.ID, cfapi.TokenSpec{Name: "x", Policies: []cfapi.Policy{e.policy(t, m, acctKey, cfapi.GroupWorkersRoutesWrite)}})
	if status(err) != 403 {
		t.Fatalf("update with a group the minter lacks = %v, want 403", err)
	}
	if !e.s.Can(ok.Value, cfapi.GroupDNSWrite, acctKey) || e.s.Can(ok.Value, cfapi.GroupWorkersRoutesWrite, acctKey) {
		t.Error("Can does not reflect the minted token's groups")
	}
}

func TestPerWorkerCan(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	m := e.minter(t, cfapi.GroupWorkersEditor)
	key, nested := cfapi.WorkerResource(acct, "worker-a")
	p := e.policy(t, m, key, cfapi.GroupWorkersEditor)
	p.Resources = map[string]any{key: nested}
	tok, err := e.c.Create(ctx, m, cfapi.TokenSpec{Name: "w", Policies: []cfapi.Policy{p}})
	if err != nil {
		t.Fatal(err)
	}
	_, na := cfapi.WorkerResource(acct, "worker-a")
	_, nb := cfapi.WorkerResource(acct, "worker-b")
	var ra, rb string
	for k := range na {
		ra = k
	}
	for k := range nb {
		rb = k
	}
	if !e.s.Can(tok.Value, cfapi.GroupWorkersEditor, ra) {
		t.Error("cannot edit worker-a")
	}
	if e.s.Can(tok.Value, cfapi.GroupWorkersEditor, rb) {
		t.Error("can edit worker-b")
	}
	if e.s.Can(tok.Value, cfapi.GroupWorkersEditor, key) {
		t.Error("per-worker token holds the whole account")
	}
}

func TestExpiryEnforced(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	e.s.SetNow(func() time.Time { return now })
	m := e.minter(t, cfapi.GroupDNSWrite)
	acctKey := "com.cloudflare.api.account." + acct
	sp := cfapi.TokenSpec{Name: "x", ExpiresOn: now.Add(time.Hour), Policies: []cfapi.Policy{e.policy(t, m, acctKey, cfapi.GroupDNSWrite)}}
	tok, err := e.c.Create(ctx, m, sp)
	if err != nil {
		t.Fatal(err)
	}
	asTok := cfapi.Minter{Kind: cfapi.KindAccount, AccountID: acct, Token: []byte(tok.Value)}

	v, err := e.c.Verify(ctx, asTok)
	if err != nil || v.Status != "active" || v.ID != tok.ID {
		t.Fatalf("live verify = %+v, %v", v, err)
	}
	if got := e.s.Live(); len(got) != 1 || got[0].Value != "" {
		t.Fatalf("Live = %+v", got)
	}

	now = now.Add(2 * time.Hour)
	v, err = e.c.Verify(ctx, asTok)
	if err != nil || v.Status != "expired" {
		t.Fatalf("expired verify = %+v, %v; want status expired", v, err)
	}
	if _, err := e.c.Get(ctx, asTok, tok.ID); status(err) != 401 {
		t.Fatalf("expired token call = %v, want 401", err)
	}
	if e.s.Can(tok.Value, cfapi.GroupDNSWrite, acctKey) {
		t.Error("Can on an expired token")
	}
	if n := len(e.s.Live()); n != 0 {
		t.Errorf("Live after expiry = %d", n)
	}

	// Deletion: a live token deleted fails with 401 too.
	sp.ExpiresOn = now.Add(time.Hour)
	tok2, err := e.c.Create(ctx, m, sp)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.c.Delete(ctx, m, tok2.ID); err != nil {
		t.Fatal(err)
	}
	_, err = e.c.Verify(ctx, cfapi.Minter{Kind: cfapi.KindAccount, AccountID: acct, Token: []byte(tok2.Value)})
	if status(err) != 401 {
		t.Fatalf("deleted token verify = %v, want 401", err)
	}
	if len(e.s.Live()) != 0 {
		t.Error("deleted token still Live")
	}
}

func TestIPFilterRefusal(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	m := e.minter(t, cfapi.GroupDNSWrite)
	e.s.SetIPFilter(string(m.Token), "192.0.2.0/24")

	e.s.SetClientIP("198.51.100.9")
	_, err := e.c.Verify(ctx, m)
	if status(err) != 403 || !cfapi.IPRefused(err) {
		t.Fatalf("outside the filter = %v, want a 403 IP refusal", err)
	}
	e.s.SetClientIP("192.0.2.77")
	if _, err := e.c.Verify(ctx, m); err != nil {
		t.Fatalf("inside the filter: %v", err)
	}

	// A minted token's condition is enforced against its own calls.
	acctKey := "com.cloudflare.api.account." + acct
	tok, err := e.c.Create(ctx, m, cfapi.TokenSpec{Name: "x", IPIn: []string{"203.0.113.0/24"}, Policies: []cfapi.Policy{e.policy(t, m, acctKey, cfapi.GroupDNSWrite)}})
	if err != nil {
		t.Fatal(err)
	}
	asTok := cfapi.Minter{Kind: cfapi.KindAccount, AccountID: acct, Token: []byte(tok.Value)}
	if _, err := e.c.Verify(ctx, asTok); !cfapi.IPRefused(err) {
		t.Fatalf("minted token outside its condition = %v", err)
	}
	e.s.SetClientIP("203.0.113.5")
	if _, err := e.c.Verify(ctx, asTok); err != nil {
		t.Fatalf("minted token inside its condition: %v", err)
	}
}

func TestExpiryUpdateToggle(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	m := e.minter(t, cfapi.GroupDNSWrite)
	acctKey := "com.cloudflare.api.account." + acct
	t0 := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	sp := cfapi.TokenSpec{Name: "x", ExpiresOn: t0, Policies: []cfapi.Policy{e.policy(t, m, acctKey, cfapi.GroupDNSWrite)}}
	tok, err := e.c.Create(ctx, m, sp)
	if err != nil {
		t.Fatal(err)
	}
	sp.ExpiresOn = t0.Add(time.Hour)
	if err := e.c.Update(ctx, m, tok.ID, sp); err != nil {
		t.Fatal(err)
	}
	got, _ := e.c.Get(ctx, m, tok.ID)
	if !got.ExpiresOn.Equal(sp.ExpiresOn) {
		t.Fatalf("expiry after update = %v, want %v", got.ExpiresOn, sp.ExpiresOn)
	}

	e.s.SetExpiryUpdate(false)
	sp.ExpiresOn = t0.Add(5 * time.Hour)
	sp.Name = "renamed"
	if err := e.c.Update(ctx, m, tok.ID, sp); err != nil {
		t.Fatalf("update with expiry ignored must still succeed: %v", err)
	}
	got, _ = e.c.Get(ctx, m, tok.ID)
	if !got.ExpiresOn.Equal(t0.Add(time.Hour)) {
		t.Errorf("expiry moved to %v despite SetExpiryUpdate(false)", got.ExpiresOn)
	}
	if got.Name != "renamed" {
		t.Errorf("other fields should still update; name = %q", got.Name)
	}
}

func TestNameLengthAndBearers(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	m := e.minter(t, cfapi.GroupDNSWrite)
	acctKey := "com.cloudflare.api.account." + acct
	p := e.policy(t, m, acctKey, cfapi.GroupDNSWrite)
	if _, err := e.c.Create(ctx, m, cfapi.TokenSpec{Name: strings.Repeat("n", 121), Policies: []cfapi.Policy{p}}); status(err) != 400 {
		t.Fatalf("121-char name = %v, want 400", err)
	}
	if _, err := e.c.Create(ctx, m, cfapi.TokenSpec{Name: strings.Repeat("n", 120), Policies: []cfapi.Policy{p}}); err != nil {
		t.Fatalf("120-char name: %v", err)
	}
	other := e.minter(t, cfapi.GroupDNSWrite)
	if _, err := e.c.List(ctx, other); err != nil {
		t.Fatal(err)
	}
	b := e.s.Bearers("POST", "/accounts/"+acct+"/tokens")
	if len(b) != 2 || b[0] != string(m.Token) {
		t.Errorf("POST bearers = %v", b)
	}
	l := e.s.Bearers("GET", "/accounts/"+acct+"/tokens")
	if len(l) == 0 || l[len(l)-1] != string(other.Token) {
		t.Errorf("list bearer = %v, want the second minter", l)
	}
}

func TestFailNext(t *testing.T) {
	e := setup(t)
	m := e.minter(t)
	e.s.FailNext(2, 503)
	for i := 0; i < 2; i++ {
		if _, err := e.c.Verify(context.Background(), m); status(err) != 503 {
			t.Fatalf("call %d = %v", i, err)
		}
	}
	if _, err := e.c.Verify(context.Background(), m); err != nil {
		t.Fatalf("after the failures: %v", err)
	}
}

func TestDefaultGroupsCoverDenyList(t *testing.T) {
	have := map[string]bool{}
	for _, g := range cffake.DefaultGroups() {
		have[g.Name] = true
	}
	want := append([]string{cfapi.GroupWorkersEditor, cfapi.GroupWorkersScriptsWrite, cfapi.GroupWorkersRoutesWrite, cfapi.GroupZoneRead, cfapi.GroupDNSWrite, cfapi.GroupAccessAppsWrite}, cfapi.BuiltinDenyNames...)
	for _, n := range want {
		if !have[n] {
			t.Errorf("DefaultGroups lacks %q", n)
		}
	}
}
