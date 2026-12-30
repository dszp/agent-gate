package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

const ghMinterBody = `
[github.minter.personal]
label = "  GitHub: personal account  "
client_id = "<app-client-id>"
installation_id = 12345678
account = "<account-login>"
account_type = "User"
`

func TestLoadGitHub(t *testing.T) {
	items, err := loadCF(t, ghMinterBody+`
[github.minter.org]
label = "GitHub: organization"
client_id = "<org-app-client-id>"
installation_id = 87654321
account = "example-org"
account_type = "Organization"
`)
	if err != nil {
		t.Fatal(err)
	}
	want := &GitHub{
		ChangeDefault:  2 * time.Hour,
		ChangeMax:      12 * time.Hour,
		HelperFallback: "quit",
		Minters: map[string]GHMinter{
			"personal": {Name: "personal", Label: "GitHub: personal account", ClientID: "<app-client-id>", InstallationID: 12345678, Account: "<account-login>", AccountType: "User"},
			"org":      {Name: "org", Label: "GitHub: organization", ClientID: "<org-app-client-id>", InstallationID: 87654321, Account: "example-org", AccountType: "Organization"},
		},
	}
	if !reflect.DeepEqual(items.GitHub, want) {
		t.Fatalf("GitHub = %+v\nwant %+v", items.GitHub, want)
	}
	if !items.GitHub.Active() {
		t.Fatal("Active() = false with minters")
	}

	items, err = loadCF(t, "[github]\nchange_default = \"1h\"\nchange_max = \"4h\"\nhelper_fallback = \"askpass\"\n")
	if err != nil {
		t.Fatal(err)
	}
	g := items.GitHub
	if g == nil || g.ChangeDefault != time.Hour || g.ChangeMax != 4*time.Hour || g.HelperFallback != "askpass" || g.Active() {
		t.Fatalf("GitHub = %+v", g)
	}
}

func TestLoadGitHubRefused(t *testing.T) {
	without := func(key string) string {
		var out []string
		for _, line := range strings.Split(ghMinterBody, "\n") {
			if !strings.HasPrefix(line, key+" ") {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
	with := func(key, value string) string {
		return without(key) + key + " = " + value + "\n"
	}
	named := func(name string) string {
		return strings.Replace(ghMinterBody, "minter.personal", "minter."+name, 1)
	}
	for name, c := range map[string]struct{ body, want string }{
		"no label":              {without("label"), "label"},
		"long label":            {with("label", `"`+strings.Repeat("a", 65)+`"`), "label"},
		"no client_id":          {without("client_id"), "client_id"},
		"spaced client_id":      {with("client_id", `"a b"`), "client_id"},
		"no installation_id":    {without("installation_id"), "installation_id"},
		"negative installation": {with("installation_id", "-1"), "installation_id"},
		"no account":            {without("account"), "account"},
		"spaced account":        {with("account", `"a b"`), "account"},
		"no account_type":       {without("account_type"), "account_type"},
		"bad account_type":      {with("account_type", `"user"`), "account_type"},
		"name gh":               {named("gh"), "reserved"},
		"bad name":              {named("Bad_Name"), "name must be"},
		"unknown key":           {ghMinterBody + "app_id = 1\n", "unknown key"},
		"fallback":              {"[github]\nhelper_fallback = \"prompt\"\n", "helper_fallback"},
		"max over 12h":          {"[github]\nchange_max = \"13h\"\n", "change_max"},
		"max under 1h":          {"[github]\nchange_max = \"30m\"\n", "change_max"},
		"default under 1h":      {"[github]\nchange_default = \"30m\"\n", "change_default"},
		"part hours":            {"[github]\nchange_default = \"90m\"\n", "change_default"},
		"default over max":      {"[github]\nchange_default = \"4h\"\nchange_max = \"2h\"\n", "exceeds"},
	} {
		if _, err := loadCF(t, c.body); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one naming %q", name, err, c.want)
		}
	}
}

// TestGitHubSpecExample loads the design spec's minter block as written.
func TestGitHubSpecExample(t *testing.T) {
	items, err := loadCF(t, `
[github.minter.personal]
label = "GitHub: personal account"
client_id = "<app-client-id>"          # JWT issuer
installation_id = 12345678
account = "<account-login>"            # the installation's account
account_type = "User"                  # or "Organization"
`)
	if err != nil {
		t.Fatal(err)
	}
	want := GHMinter{Name: "personal", Label: "GitHub: personal account", ClientID: "<app-client-id>", InstallationID: 12345678, Account: "<account-login>", AccountType: "User"}
	if got := items.GitHub.Minters["personal"]; got != want {
		t.Fatalf("minter = %+v\nwant %+v", got, want)
	}
}

func TestGitHubAbsentInactive(t *testing.T) {
	items, err := loadCF(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if items.GitHub != nil || items.GitHub.Active() {
		t.Fatalf("GitHub = %+v, want nil and inactive", items.GitHub)
	}
}

func TestReservedItemNameGH(t *testing.T) {
	_, err := loadCF(t, "[item.gh]\nkind = \"ssh-group\"\ndefault = \"1h\"\nmax = \"1h\"\n")
	if err == nil || !strings.Contains(err.Error(), "reserved item name") {
		t.Fatalf("err = %v, want reserved item name", err)
	}
}
