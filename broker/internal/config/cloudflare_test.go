package config

import (
	"fmt"
	"reflect"
	"slices"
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
account_id = "`+testAccount+`"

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
		StoredTags:    []string{"opgate", "cloudflare"},
		StoredDefault: 90 * 24 * time.Hour,
		StoredMax:     365 * 24 * time.Hour,
		Minters: map[string]CFMinter{
			"main":     {Name: "main", Kind: "account", Label: "Cloudflare: main account", AccountID: testAccount},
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

// testAccount is a synthetic account ID: 32 lowercase hex characters.
var testAccount = strings.Repeat("0a", 16)

var cfMinterOK = "\n[cloudflare.minter.main]\nkind=\"account\"\nlabel=\"Main\"\naccount_id=\"" + testAccount + "\"\n"

func TestCloudflareRejects(t *testing.T) {
	long := strings.Repeat("x", 65)
	cases := []struct{ name, body, wantIn string }{
		{"missing host_label", cfMinterOK, "host_label"},
		{"bad host_label", "[cloudflare]\nhost_label=\"Host A\"" + cfMinterOK, "host_label"},
		{"host_label too long", "[cloudflare]\nhost_label=\"" + strings.Repeat("a", 33) + "\"" + cfMinterOK, "host_label"},
		{"user minter with account_id", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.u]\nkind=\"user\"\nlabel=\"U\"\naccount_id=\"acct-main\"", "account_id"},
		{"account minter without account_id", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"account\"\nlabel=\"A\"", "account_id"},
		{"account_id with a slash", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"account\"\nlabel=\"A\"\naccount_id=\"a/b\"", "account_id"},
		{"duplicate account_id", "[cloudflare]\nhost_label=\"h\"" + cfMinterOK + "[cloudflare.minter.second]\nkind=\"account\"\nlabel=\"Second\"\naccount_id=\"" + testAccount + "\"", "one minter per account"},
		{"account_id not 32 hex", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"account\"\nlabel=\"A\"\naccount_id=\"acct-main\"", "32 lowercase hex"},
		{"account_id upper-case hex", "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"account\"\nlabel=\"A\"\naccount_id=\"" + strings.ToUpper(testAccount) + "\"", "32 lowercase hex"},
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
		{"minted_ip unknown word", cfIP(`"everywhere"`), `"everywhere"`},
		{"minted_ip bad CIDR names the entry", cfIP(`["192.0.2.0/24", "192.0.2.300/24"]`), `"192.0.2.300/24"`},
		{"minted_ip bare address", cfIP(`["192.0.2.7"]`), `"192.0.2.7"`},
		{"minted_ip non-string entry", cfIP(`["192.0.2.0/24", 7]`), "entry 2"},
		{"minted_ip not a string or list", cfIP(`7`), "minted_ip"},
		{"minted_ip empty list", cfIP(`[]`), "minted_ip"},
		{"minted_ip 17 entries", cfIP(`[` + strings.TrimSuffix(strings.Repeat(`"192.0.2.0/24",`, 17), ",") + `]`), "at most 16"},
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

func cfIP(v string) string {
	return "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"user\"\nlabel=\"A\"\nminted_ip=" + v
}

func TestMintedIPParse(t *testing.T) {
	long := make([]string, 16)
	for i := range long {
		long[i] = fmt.Sprintf("198.51.100.%d/32", i)
	}
	cases := []struct {
		name, v string
		cidrs   []string
		egress  bool
	}{
		{"absent", "", nil, false},
		{"none", `"none"`, nil, false},
		{"egress", `"egress"`, nil, true},
		{"cidrs", `["192.0.2.0/24", "2001:db8::/32"]`, []string{"192.0.2.0/24", "2001:db8::/32"}, false},
		{"host bits are masked", `["192.0.2.77/24"]`, []string{"192.0.2.0/24"}, false},
		{"sixteen entries", `["` + strings.Join(long, `","`) + `"]`, long, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := "[cloudflare]\nhost_label=\"h\"\n[cloudflare.minter.a]\nkind=\"user\"\nlabel=\"A\"\n"
			if c.v != "" {
				body += "minted_ip=" + c.v
			}
			items, err := loadCF(t, body)
			if err != nil {
				t.Fatal(err)
			}
			m := items.Cloudflare.Minters["a"]
			if !slices.Equal(m.MintedIP, c.cidrs) || m.MintedEgress != c.egress {
				t.Fatalf("MintedIP %v egress %v, want %v %v", m.MintedIP, m.MintedEgress, c.cidrs, c.egress)
			}
		})
	}
}

func TestStoredConfigDefaults(t *testing.T) {
	items, err := loadCF(t, "[cloudflare]\n")
	if err != nil {
		t.Fatal(err)
	}
	c := items.Cloudflare
	if !slices.Equal(c.StoredTags, []string{"opgate", "cloudflare"}) || c.StoredDefault != 90*24*time.Hour || c.StoredMax != 365*24*time.Hour {
		t.Fatalf("stored defaults: tags %v, default %v, max %v", c.StoredTags, c.StoredDefault, c.StoredMax)
	}
	items, err = loadCF(t, "[cloudflare]\nstored_tags = [\"deploy\"]\nstored_default = \"30d\"\nstored_max = \"180d\"\n")
	if err != nil {
		t.Fatal(err)
	}
	c = items.Cloudflare
	if !slices.Equal(c.StoredTags, []string{"deploy"}) || c.StoredDefault != 30*24*time.Hour || c.StoredMax != 180*24*time.Hour {
		t.Fatalf("stored explicit: tags %v, default %v, max %v", c.StoredTags, c.StoredDefault, c.StoredMax)
	}
	// An empty list is no tags, not the default.
	items, err = loadCF(t, "[cloudflare]\nstored_tags = []\n")
	if err != nil || items.Cloudflare.StoredTags == nil || len(items.Cloudflare.StoredTags) != 0 {
		t.Fatalf("empty stored_tags: %+v %v", items, err)
	}
}

func TestStoredMaxRefused(t *testing.T) {
	for _, body := range []string{
		"stored_max = \"366d\"",
		"stored_max = \"12h\"",
		"stored_default = \"36h\"",
		"stored_default = \"200d\"\nstored_max = \"100d\"",
		"stored_tags = [\"\"]",
		"stored_tags = [\"a\\nb\"]",
	} {
		if _, err := loadCF(t, "[cloudflare]\n"+body+"\n"); err == nil || !strings.Contains(err.Error(), "stored_") {
			t.Errorf("%q: err = %v", body, err)
		}
	}
}
