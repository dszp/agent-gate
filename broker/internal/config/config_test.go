package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	h = time.Hour
	m = time.Minute
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadExamples(t *testing.T) {
	cfg, items, err := Load("../../examples/opgate.toml", "../../examples/items.toml")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Tiers["arm"]; got != (Tier{10 * h, 24 * h}) {
		t.Errorf("arm tier = %+v", got)
	}
	if got := cfg.Tiers["open"]; got != (Tier{2 * h, 12 * h}) {
		t.Errorf("open tier = %+v", got)
	}
	if !cfg.RequireIDRefs {
		t.Error("RequireIDRefs = false")
	}
	if cfg.RequirePRF {
		t.Error("RequirePRF = true")
	}
	if cfg.WaitMax != 10*m {
		t.Errorf("WaitMax = %v", cfg.WaitMax)
	}
	if len(cfg.Origins) != 1 || cfg.Origins[0].RPID == "" || cfg.Origins[0].Origin == "" {
		t.Errorf("Origins = %+v", cfg.Origins)
	}
	if len(cfg.Accounts) != 1 || cfg.Accounts[0].Sets["sensitive"] != "example-sensitive-token" {
		t.Errorf("Accounts = %+v", cfg.Accounts)
	}
	if len(items.Items) != 2 || len(items.Presets) != 0 {
		t.Fatalf("items=%d presets=%d", len(items.Items), len(items.Presets))
	}
	if it := items.Items["ssh-example"]; it.Mode != "window" || it.Default != 4*h || it.Max != 12*h {
		t.Errorf("window item = %+v", it)
	}
	if it := items.Items["git-sign"]; it.Kind != "git-sign" || it.Mode != "per-use" || it.Storage != "sealed" {
		t.Errorf("git-sign item = %+v", it)
	}

}

func TestLoadDefaults(t *testing.T) {
	op := write(t, "opgate.toml", "")
	it := write(t, "items.toml", "")
	cfg, items, err := Load(op, it)
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"OpBin", cfg.OpBin, "/usr/bin/op"},
		{"RequireIDRefs", cfg.RequireIDRefs, true},
		{"RequirePRF", cfg.RequirePRF, false},
		{"WaitMax", cfg.WaitMax, 10 * m},
		{"DenyCooldown", cfg.DenyCooldown, 5 * m},
		{"MaxWaiters", cfg.MaxWaiters, 3},
		{"NotifyMax", cfg.NotifyMax, 10},
		{"NotifyWindow", cfg.NotifyWindow, 10 * m},
		{"ApproveSettle", cfg.ApproveSettle, 2 * time.Second},
		{"ReasonMax", cfg.ReasonMax, 300},
		{"arm tier", cfg.Tiers["arm"], Tier{10 * h, 24 * h}},
		{"open tier", cfg.Tiers["open"], Tier{2 * h, 12 * h}},
		{"AllowedNodes", len(cfg.AllowedNodes), 0},
		{"Items", len(items.Items), 0},
	}
	for _, c := range checks {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}

func TestLoadOverrides(t *testing.T) {
	op := write(t, "opgate.toml", `
require_id_refs = false
require_prf = true
wait_max = "3m"
deny_cooldown = "3m"
max_waiters = 1
notify_max = 4
notify_window = "1h"
reason_max = 100
build_source = "/usr/local/src/opgate"
allowed_nodes = ["n1", "n2"]
[tier.arm]
default = "1h"
max = "2h"
`)
	cfg, _, err := Load(op, write(t, "items.toml", ""))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		OpBin: "/usr/bin/op", RequireIDRefs: false, RequirePRF: true,
		WaitMax: 3 * m, DenyCooldown: 3 * m, MaxWaiters: 1, NotifyMax: 4,
		NotifyWindow: h, ApproveSettle: 2 * time.Second, ReasonMax: 100, BuildSource: "/usr/local/src/opgate",
		AllowedNodes: []string{"n1", "n2"},
		Tiers: map[string]Tier{
			"arm":  {h, 2 * h},
			"open": {2 * h, 12 * h},
		},
	}
	if !reflect.DeepEqual(*cfg, want) {
		t.Errorf("got  %+v\nwant %+v", *cfg, want)
	}
}

func TestOpgateValidation(t *testing.T) {
	cases := map[string]string{
		"bad duration":     `wait_max = "abc"`,
		"tier default>max": "[tier.arm]\ndefault = \"5h\"\nmax = \"1h\"",
		"unknown key":      `wait_mx = "1m"`,
		"reason_max zero":  `reason_max = 0`,
		"max_waiters zero": `max_waiters = 0`,
		"notify_max zero":  `notify_max = -1`,
		"origin no rp_id":  "[[origin]]\norigin = \"https://x\"",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := Load(write(t, "opgate.toml", body), write(t, "items.toml", ""))
			if err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestUnknownTier(t *testing.T) {
	body := "[tier.opn]\ndefault = \"1h\"\nmax = \"1h\""
	_, _, err := Load(write(t, "opgate.toml", body), write(t, "items.toml", ""))
	if err == nil || !strings.Contains(err.Error(), `unknown tier "opn"`) {
		t.Fatalf("err = %v, want unknown tier \"opn\"", err)
	}
}

func TestItemValidation(t *testing.T) {
	cases := []struct {
		name, body, wantIn string
	}{
		{"default>max", "[item.toolong]\nkind=\"ssh-group\"\nlabel=\"A\"\ndefault=\"5h\"\nmax=\"1h\"", `item "toolong"`},
		{"unknown kind", "[item.b]\nkind=\"nope\"\nlabel=\"B\"\ndefault=\"1h\"\nmax=\"2h\"", "kind"},
		{"unknown mode", "[item.c]\nkind=\"ssh-group\"\nlabel=\"C\"\nmode=\"forever\"\ndefault=\"1h\"\nmax=\"2h\"", "mode"},
		{"budget without uses", "[item.d]\nkind=\"ssh-group\"\nlabel=\"D\"\nmode=\"budget\"\ndefault=\"1h\"\nmax=\"2h\"", "uses"},
		{"op-ref without ref", "[item.e]\nkind=\"op-ref\"\nlabel=\"E\"\ndefault=\"1h\"\nmax=\"2h\"", "ref"},
		{"op-ref name ref", "[item.f]\nkind=\"op-ref\"\nlabel=\"F\"\nref=\"op://Vault/Item/password\"\ndefault=\"1h\"\nmax=\"2h\"", "ID"},
		{"op-ref item name", "[item.f2]\nkind=\"op-ref\"\nlabel=\"F\"\nref=\"op://aaaaaaaaaaaaaaaaaaaaaaaaaa/Item/password\"\ndefault=\"1h\"\nmax=\"2h\"", "ID"},
		{"op-ref unparseable", "[item.g]\nkind=\"op-ref\"\nlabel=\"G\"\nref=\"nonsense\"\ndefault=\"1h\"\nmax=\"2h\"", "ref"},
		{"op-ref duplicate identity", "[item.h]\nkind=\"op-ref\"\nlabel=\"H\"\nref=\"op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/password\"\ndefault=\"1h\"\nmax=\"2h\"\n[item.i]\nkind=\"op-ref\"\nlabel=\"I\"\nref=\"op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/username\"\ndefault=\"1h\"\nmax=\"2h\"", "same vault and item"},
		{"git-sign window", "[item.g]\nkind=\"git-sign\"\nstorage=\"sealed\"\nmode=\"window\"", "per-use"},
		{"git-sign budget", "[item.g]\nkind=\"git-sign\"\nstorage=\"sealed\"\nmode=\"budget\"\nuses=2", "per-use"},
		{"git-sign uses", "[item.g]\nkind=\"git-sign\"\nstorage=\"sealed\"\nuses=2", "uses"},
		{"git-sign vault", "[item.g]\nkind=\"git-sign\"\nstorage=\"vault\"\nref=\"op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/key\"", "sealed"},
		{"git-sign no storage", "[item.g]\nkind=\"git-sign\"", "sealed"},
		{"git-sign window times", "[item.g]\nkind=\"git-sign\"\nstorage=\"sealed\"\ndefault=\"1h\"\nmax=\"2h\"", "default or max"},
		{"git-sign projects", "[item.g]\nkind=\"git-sign\"\nstorage=\"sealed\"\nprojects=[\"*\"]", "projects"},
		{"preset missing item", "[preset.p]\nlabel=\"P\"\nitems=[\"ghost\"]", "ghost"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := Load(write(t, "opgate.toml", ""), write(t, "items.toml", c.body))
			if err == nil {
				t.Fatal("want error")
			}
			if !strings.Contains(err.Error(), c.wantIn) {
				t.Errorf("error %q does not mention %q", err, c.wantIn)
			}
		})
	}
}

// An item ref may name its field (a template ID like client-id or a label)
// as long as the vault and item are IDs; the daemon resolves the field.
func TestItemRefFieldName(t *testing.T) {
	for _, field := range []string{"client-id", "Client ID"} {
		body := "[item.svc]\nkind=\"op-ref\"\nlabel=\"S\"\nref=\"op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/" + field + "\"\ndefault=\"1h\"\nmax=\"2h\""
		if _, _, err := Load(write(t, "opgate.toml", ""), write(t, "items.toml", body)); err != nil {
			t.Errorf("field %q: %v", field, err)
		}
	}
}

func TestParseDuration(t *testing.T) {
	ok := map[string]time.Duration{"5": 5 * h, "30m": 30 * m, "4h": 4 * h, "1d": 24 * h}
	for in, want := range ok {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "-1h", "abc", "0", "h"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q): want error", in)
		}
	}
}

func TestChips(t *testing.T) {
	cases := []struct {
		def, max time.Duration
		want     []time.Duration
	}{
		{4 * h, 12 * h, []time.Duration{30 * m, h, 2 * h, 4 * h, 8 * h, 12 * h}},
		{90 * m, 4 * h, []time.Duration{30 * m, h, 90 * m, 2 * h, 4 * h}},
	}
	for _, c := range cases {
		if got := Chips(c.def, c.max); !reflect.DeepEqual(got, c.want) {
			t.Errorf("Chips(%v, %v) = %v, want %v", c.def, c.max, got, c.want)
		}
	}
}

func TestReservedItemAndGroupNames(t *testing.T) {
	for _, name := range []string{"arm", "open", "all"} {
		for _, kind := range []string{"ssh-group", "op-ref"} {
			items := write(t, "items.toml", "[item."+name+"]\nkind = \""+kind+"\"\n"+
				"ref = \"op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/password\"\n"+
				"default = \"1h\"\nmax = \"1h\"\n")
			if _, err := loadItems(items); err == nil || !strings.Contains(err.Error(), "reserved item name") {
				t.Errorf("%s %s: %v", name, kind, err)
			}
		}
	}
}

func TestVaultSSHConfigRequiresTrustedPublicKey(t *testing.T) {
	items := write(t, "items.toml", `[item.example]
kind = "ssh-group"
storage = "vault"
ref = "op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/password"
default = "1h"
max = "1h"
`)
	if _, err := loadItems(items); err == nil || !strings.Contains(err.Error(), "public_key") {
		t.Fatalf("missing vault SSH public key: %v", err)
	}
}

// Final review m16 and m19: wait_max above 10m and unknown set names are
// refused instead of outliving the client or being ignored.
func TestWaitMaxCapAndSetNames(t *testing.T) {
	for name, body := range map[string]string{
		"wait_max over 10m": `wait_max = "11m"`,
		"misspelt set":      "[[account]]\nname = \"a\"\n[account.sets]\nsensitve = \"tok\"",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := Load(write(t, "opgate.toml", body), write(t, "items.toml", ""))
			if err == nil || !strings.Contains(err.Error(), map[bool]string{true: "unknown set", false: "wait_max"}[strings.Contains(body, "sets")]) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	if _, _, err := Load(write(t, "opgate.toml", `wait_max = "10m"`), write(t, "items.toml", "")); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteParse(t *testing.T) {
	body := "[remote.mac-dev]\nuid = 981\nlabel = \"Mac (Xcode)\"\n[remote.build-2]\nuid = 982\nlabel = \"Build box\"\n"
	cfg, _, err := Load(write(t, "opgate.toml", body), write(t, "items.toml", ""))
	if err != nil {
		t.Fatal(err)
	}
	want := []Remote{{"build-2", 982, "Build box"}, {"mac-dev", 981, "Mac (Xcode)"}}
	if !reflect.DeepEqual(cfg.Remotes, want) {
		t.Errorf("Remotes = %+v, want %+v", cfg.Remotes, want)
	}
}

func TestRemoteLabelTrimmed(t *testing.T) {
	cfg, _, err := Load(write(t, "opgate.toml", "[remote.a]\nuid=981\nlabel=\"  Mac  \"\n"), write(t, "items.toml", ""))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Remotes[0].Label != "Mac" {
		t.Errorf("label = %q", cfg.Remotes[0].Label)
	}
}

func TestRemoteRejects(t *testing.T) {
	cases := []struct{ name, body, wantIn string }{
		{"bad name", "[remote.Mac_1]\nuid=981\nlabel=\"M\"", "name"},
		{"colon in name", "[remote.\"a:b\"]\nuid=981\nlabel=\"M\"", "name"},
		{"reserved name", "[remote.this-host]\nuid=981\nlabel=\"M\"", "reserved"},
		{"duplicate uid", "[remote.a]\nuid=981\nlabel=\"A\"\n[remote.b]\nuid=981\nlabel=\"B\"", "uid 981"},
		{"missing uid", "[remote.a]\nlabel=\"A\"", "uid"},
		{"missing label", "[remote.a]\nuid=981", "label"},
		{"long label", "[remote.a]\nuid=981\nlabel=\"" + strings.Repeat("x", 65) + "\"", "label"},
		{"duplicate label", "[remote.a]\nuid=981\nlabel=\"Mac\"\n[remote.b]\nuid=982\nlabel=\"Mac\"", "label"},
		{"duplicate label, case and space", "[remote.a]\nuid=981\nlabel=\"Mac\"\n[remote.b]\nuid=982\nlabel=\"  mAC \"", "label"},
		{"unknown key", "[remote.a]\nuid=981\nlabel=\"A\"\nhost=\"h\"", "host"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := Load(write(t, "opgate.toml", c.body), write(t, "items.toml", ""))
			if err == nil || !strings.Contains(err.Error(), c.wantIn) {
				t.Errorf("error %v, want one mentioning %q", err, c.wantIn)
			}
		})
	}
}

func TestItemProjectEntries(t *testing.T) {
	item := func(p string) string {
		return "[item.s]\nkind=\"op-ref\"\nlabel=\"S\"\nref=\"op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/password\"\ndefault=\"1h\"\nmax=\"2h\"\nprojects=[\"" + p + "\"]"
	}
	for p, ok := range map[string]bool{
		"*": true, "/home/x/proj": true, "remote:mac-dev:*": true, "remote:mac-dev:/Users/x/proj": true,
		"proj": false, "remote:mac-dev": false, "remote:mac-dev:proj": false, "remote:Mac_1:*": false, "remote::*": false,
	} {
		_, _, err := Load(write(t, "opgate.toml", ""), write(t, "items.toml", item(p)))
		if (err == nil) != ok {
			t.Errorf("projects entry %q: err = %v, want ok = %v", p, err, ok)
		}
	}
}
