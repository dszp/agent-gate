package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func loadCF(t *testing.T, body string) (*Items, error) {
	t.Helper()
	_, items, err := Load(write(t, "opgate.toml", ""), write(t, "items.toml", body))
	return items, err
}

func TestCloudflareParse(t *testing.T) {
	items, err := loadCF(t, `
[cloudflare]
host_label = "host-a"
deny = ["Zone Settings Write", "DNS Write"]

[cloudflare.minter.main]
kind = "account"
label = "Cloudflare: main account"
account_id = "acct-main"

[cloudflare.minter.personal]
kind = "user"
label = "  Cloudflare: user  "
`)
	if err != nil {
		t.Fatal(err)
	}
	want := &Cloudflare{
		HostLabel:     "host-a",
		Deny:          []string{"Zone Settings Write", "DNS Write"},
		ChangeDefault: 2 * time.Hour,
		ChangeMax:     12 * time.Hour,
		Minters: map[string]CFMinter{
			"main":     {Name: "main", Kind: "account", Label: "Cloudflare: main account", AccountID: "acct-main"},
			"personal": {Name: "personal", Kind: "user", Label: "Cloudflare: user"},
		},
	}
	if !reflect.DeepEqual(items.Cloudflare, want) {
		t.Fatalf("Cloudflare = %+v\nwant %+v", items.Cloudflare, want)
	}
}

func TestCloudflareExplicitDurations(t *testing.T) {
	items, err := loadCF(t, "[cloudflare]\nchange_default = \"1h\"\nchange_max = \"4h\"\n")
	if err != nil {
		t.Fatal(err)
	}
	c := items.Cloudflare
	if c == nil || c.ChangeDefault != time.Hour || c.ChangeMax != 4*time.Hour || len(c.Minters) != 0 {
		t.Fatalf("Cloudflare = %+v", c)
	}
}

const cfMinterOK = "\n[cloudflare.minter.main]\nkind=\"account\"\nlabel=\"Main\"\naccount_id=\"acct-main\"\n"

func TestCloudflareRejects(t *testing.T) {
	long := strings.Repeat("x", 65)
	cases := []struct{ name, body, wantIn string }{
		{"missing host_label", cfMinterOK, "host_label"},
		{"bad host_label", "[cloudflare]\nhost_label=\"Host A\"" + cfMinterOK, "host_label"},
		{"host_label too long", "[cloudflare]\nhost_label=\"" + strings.Repeat("a", 33) + "\"" + cfMinterOK, "host_label"},
		{"user minter with account_id", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.u]\nkind=\"user\"\nlabel=\"U\"\naccount_id=\"acct-main\"", "account_id"},
		{"account minter without account_id", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"account\"\nlabel=\"A\"", "account_id"},
		{"account_id with a slash", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"account\"\nlabel=\"A\"\naccount_id=\"a/b\"", "account_id"},
		{"duplicate account_id", "[cloudflare]\nhost_label=\"h\"" + cfMinterOK + "[cloudflare.minter.second]\nkind=\"account\"\nlabel=\"Second\"\naccount_id=\"acct-main\"", "One minter per account"},
		{"bad minter name", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.Main_1]\nkind=\"user\"\nlabel=\"M\"", "name"},
		{"minter name with colon", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.\"a:b\"]\nkind=\"user\"\nlabel=\"M\"", "name"},
		{"unknown kind", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"zone\"\nlabel=\"A\"", "kind"},
		{"missing kind", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nlabel=\"A\"", "kind"},
		{"missing label", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"user\"", "label"},
		{"blank label", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"user\"\nlabel=\"   \"", "label"},
		{"long label", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"user\"\nlabel=\"" + long + "\"", "label"},
		{"default above max", "[cloudflare]\nchange_default=\"6h\"\nchange_max=\"3h\"", "change_default"},
		{"default not whole hours", "[cloudflare]\nchange_default=\"90m\"", "whole hours"},
		{"max not whole hours", "[cloudflare]\nchange_max=\"150m\"", "whole hours"},
		{"default below 1h", "[cloudflare]\nchange_default=\"30m\"", "whole hours"},
		{"unparsable duration", "[cloudflare]\nchange_max=\"soon\"", "change_max"},
		{"empty deny entry", "[cloudflare]\ndeny=[\"DNS Write\", \" \"]", "deny"},
		{"unknown key", "[cloudflare]\nhost_label=\"h\"\nbogus=1", "bogus"},
		{"unknown minter key", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"user\"\nlabel=\"A\"\ntoken=\"x\"", "token"},
		{"minted_ip not yet supported", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"user\"\nlabel=\"A\"\nminted_ip=\"egress\"", "minted_ip"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			items, err := loadCF(t, c.body)
			if err == nil || !strings.Contains(err.Error(), c.wantIn) {
				t.Fatalf("error %v, want one mentioning %q", err, c.wantIn)
			}
			if items != nil {
				t.Fatal("Items returned alongside an error")
			}
		})
	}
}

func TestItemNamedCFReserved(t *testing.T) {
	for _, kind := range []string{"ssh-group", "op-ref"} {
		items := write(t, "items.toml", "[item.cf]\nkind = \""+kind+"\"\n"+
			"ref = \"op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/password\"\n"+
			"default = \"1h\"\nmax = \"1h\"\n")
		if _, err := loadItems(items); err == nil || !strings.Contains(err.Error(), "reserved item name") {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

func TestNoCloudflareSectionNil(t *testing.T) {
	for _, body := range []string{"", "[item.s]\nkind=\"op-ref\"\nlabel=\"S\"\nref=\"op://aaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbb/password\"\ndefault=\"1h\"\nmax=\"2h\"\n"} {
		items, err := loadCF(t, body)
		if err != nil {
			t.Fatal(err)
		}
		if items.Cloudflare != nil {
			t.Fatalf("Cloudflare = %+v, want nil without a [cloudflare] section", items.Cloudflare)
		}
	}
}

func TestCloudflareValidateFile(t *testing.T) {
	if err := ValidateFile("items", write(t, "items.toml", "[cloudflare]\nchange_default=\"90m\"")); err == nil {
		t.Fatal("ValidateFile accepted a bad [cloudflare] section")
	}
}
