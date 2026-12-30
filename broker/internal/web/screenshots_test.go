package web

import (
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// TestServeScreenshots serves the approval page with made-up data, for the
// screenshots under docs/images. It is skipped unless OPGATE_SCREENSHOTS
// names a listen address, and then serves until OPGATE_SCREENSHOTS_FOR
// (default 15m) passes:
//
//	OPGATE_SCREENSHOTS=127.0.0.1:8765 go test -count=1 -timeout 0 -run TestServeScreenshots ./internal/web
//
// Every name, path and ID here is invented, so the images identify no one.
// Passkey approval doesn't work against it: the page is for looking at.
func TestServeScreenshots(t *testing.T) {
	addr := os.Getenv("OPGATE_SCREENSHOTS")
	if addr == "" {
		t.Skip("set OPGATE_SCREENSHOTS=<host:port> to serve the page for screenshots")
	}
	serveFor := 15 * time.Minute
	if v := os.Getenv("OPGATE_SCREENSHOTS_FOR"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			t.Fatal(err)
		}
		serveFor = d
	}

	const (
		sharedVault  = "shrdvau1tshrdvau1tshrdvau1"
		projectVault = "projvau1tprojvau1tprojvau1"
		smtpItem     = "smtpre1aysmtpre1aysmtpre1a"
		dbItem       = "stagingdbstagingdbstagingd"
		monItem      = "monitorapimonitorapimonito"
		payItem      = "paymentsbxpaymentsbxpaymen"
	)
	opRef := func(vault, item, field string) string { return "op://" + vault + "/" + item + "/" + field }

	var e *env
	e = newEnvWith(t, func(d *Deps) {
		d.Config.Remotes = []config.Remote{{Name: "mac", UID: 981, Label: "Dev Mac"}}
		d.Items = &config.Items{
			Items: map[string]config.Item{
				"ansible-vault": {Name: "ansible-vault", Kind: "op-ref", Label: "Ansible vault password",
					Ref: opRef(sharedVault, "ansiblevau1tansiblevau1tan", "password"), Mode: "window",
					Default: 2 * time.Hour, Max: 12 * time.Hour, Projects: []string{"/home/alex/projects/infra"}},
				"deploy-ssh": {Name: "deploy-ssh", Kind: "ssh-group", Label: "Deploy SSH key", Mode: "window",
					Default: time.Hour, Max: 4 * time.Hour},
				"backup-ssh": {Name: "backup-ssh", Kind: "ssh-group", Label: "Backup SSH key", Mode: "window",
					Default: 2 * time.Hour, Max: 12 * time.Hour},
				"git-sign": {Name: "git-sign", Kind: "git-sign", Label: "Git release tags", Storage: "sealed", Mode: "per-use"},
			},
			Presets: map[string]config.Preset{"ops": {Name: "ops", Label: "Ops", Items: []string{"deploy-ssh", "backup-ssh"}}},
			Cloudflare: &config.Cloudflare{HostLabel: "devbox", Minters: map[string]config.CFMinter{
				"main": {Name: "main", Kind: "account", Label: "Cloudflare: Example Co", AccountID: cfAccount},
			}},
		}
		d.Cloudflare = func() cfmint.Snapshot {
			return cfmint.Snapshot{Minters: e.st.CF().Minters}
		}
		d.CFLock = func(string) error { return nil }
		d.CFLockChange = func(string) error { return nil }
	})
	e.denyFn = func([]string) error { return nil }
	e.clk.now = time.Now()
	acct, zone := []string{"com.cloudflare.api.account"}, []string{"com.cloudflare.api.account.zone"}
	if err := e.st.UpdateCF(func(s *store.CFState) error {
		s.Minters = map[string]store.CFMinterStatus{"main": {Status: "active", VerifiedAt: e.clk.now.Add(-time.Hour),
			Expires: e.clk.now.AddDate(0, 0, 80), Groups: []store.CFGroup{
				{ID: "pg-workers-scripts-write", Name: "Workers Scripts Write", Scopes: acct},
				{ID: "pg-workers-routes-write", Name: "Workers Routes Write", Scopes: zone},
				{ID: "pg-dns-write", Name: "DNS Write", Scopes: zone},
			}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := e.st.SetNames(store.NameCache{
		Vaults: map[string]string{sharedVault: "Agents-Shared", projectVault: "Agents-Projects"},
		Items: map[string]string{
			projectVault + "/" + smtpItem + "/credential": "smtp-relay / credential",
			projectVault + "/" + dbItem + "/password":     "staging-db / password",
			sharedVault + "/" + monItem + "/credential":   "monitoring-api / credential",
			projectVault + "/" + payItem + "/credential":  "payment-sandbox / credential",
			// Approvals record the account, and their labels are keyed by it.
			"example-org\x00" + opRef(sharedVault, monItem, "credential"):  "monitoring-api / credential",
			"example-org\x00" + opRef(projectVault, payItem, "credential"): "payment-sandbox / credential",
		},
		AccountVaults: map[string]map[string]string{"example-org": {sharedVault: "Agents-Shared", projectVault: "Agents-Projects"}},
	}); err != nil {
		t.Fatal(err)
	}
	pk := newSoft(t).passkey()
	pk.Label, pk.Authenticator, pk.Created = "Laptop", "iCloud Keychain", e.clk.now.AddDate(0, 0, -30)
	if err := e.st.AddPasskey(pk); err != nil {
		t.Fatal(err)
	}

	for _, a := range []store.Approval{
		{Project: "/home/alex/projects/infra", Ref: opRef(sharedVault, monItem, "credential"), Account: "example-org"},
		{Project: "/home/alex/projects/webshop", Ref: opRef(projectVault, payItem, "credential"), Account: "example-org"},
	} {
		a.ApprovedAt = e.clk.now.Add(-26 * time.Hour)
		a.Passkey = pk.ID
		if err := e.st.Approve(a); err != nil {
			t.Fatal(err)
		}
	}

	e.addPending(refPending("/home/alex/projects/webshop", opRef(projectVault, smtpItem, "credential"),
		"send the order-confirmation test emails from staging"))
	e.addPending(refPending("/home/alex/projects/webshop", opRef(projectVault, dbItem, "password"),
		"run the staging database migration"))
	remote := refPending("remote:mac:/Users/alex/code/webshop", opRef(projectVault, smtpItem, "credential"),
		"local test run of the mailer")
	remote.Origin = "mac"
	e.addPending(remote)

	s, err := cfscope.Parse([]byte(`{"minter":"main","account":["Workers Scripts Write"],"zones":{"example.com":["Workers Routes Write"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	s.Accounts[0].AccountID = cfAccount
	e.addPending(store.Pending{Kind: store.KindCFScope, Project: "/home/alex/projects/site", CFMinter: s.Minter,
		CFScope: s.Canonical(), Digest: s.Digest(), Reason: "deploy the marketing site worker",
		DenyKey: "cf:/home/alex/projects/site", Sensitive: true})

	e.addPending(store.Pending{Kind: store.KindAction, Action: "git-sign git-sign",
		Reason: "https://git.example.com/example/webshop.git", Digest: strings.Repeat("ab", 32), Sensitive: true, Waiting: 1,
		DenyKey: "git-sign git-sign", Facts: []store.Fact{
			{Label: "Tag", Value: "v2.4.0"},
			{Label: "Object", Value: "commit 3f9c2a1e7b5d4c8a9e0f1b2c3d4e5f6a7b8c9d0e"},
			{Label: "Tagger", Value: "Alex Example <alex@example.com>"},
			{Label: "Message", Value: "Release 2.4.0 (4 lines)"},
		}})

	e.gr.Apply(grants.Unlock{Arm: 10 * time.Hour},
		map[string]config.Tier{"arm": {Max: 24 * time.Hour}, "open": {Max: 12 * time.Hour}}, nil)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The handler checks for the tailnet host, a tailnet peer and the
		// configured origin, as page() sets them for the Node tests.
		r.Host = testRP
		r.RemoteAddr = "100.64.0.9:41000"
		if r.Method == http.MethodPost {
			r.Header.Set("Origin", testOrigin)
		}
		e.h.ServeHTTP(w, r)
	})}
	go srv.Serve(ln)
	t.Logf("serving the screenshot page on http://%s for %s", ln.Addr(), serveFor)
	time.Sleep(serveFor)
	srv.Close()
}
