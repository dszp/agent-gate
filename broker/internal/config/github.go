package config

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// GitHub is the [github] section of items.toml. A nil *GitHub means the
// section is absent; one with no Minters is present but inactive.
type GitHub struct {
	// ChangeDefault and ChangeMax bound a per-change window. Both are whole
	// hours, at least one and at most ghChangeLimit.
	ChangeDefault, ChangeMax time.Duration
	// HelperFallback is what the git credential helper does when it refuses:
	// "quit" stops git, "askpass" lets git go on to its askpass.
	HelperFallback string
	Minters        map[string]GHMinter
}

// GHMinter is one installation of one GitHub App. The app's private key
// lives in the seal, never in config.
type GHMinter struct {
	Name, Label, ClientID string
	InstallationID        int64
	// Account and AccountType ("User" or "Organization") are what the
	// installation must report for opgate to mint from it.
	Account, AccountType string
}

// Active reports whether any minter is configured.
func (g *GitHub) Active() bool { return g != nil && len(g.Minters) > 0 }

type rawGitHub struct {
	ChangeDefault  string                 `toml:"change_default"`
	ChangeMax      string                 `toml:"change_max"`
	HelperFallback string                 `toml:"helper_fallback"`
	Minters        map[string]rawGHMinter `toml:"minters"`
}

type rawGHMinter struct {
	Label          string `toml:"label"`
	ClientID       string `toml:"client_id"`
	InstallationID int64  `toml:"installation_id"`
	Account        string `toml:"account"`
	AccountType    string `toml:"account_type"`
}

const (
	ghChangeLimit = 12 * time.Hour
	ghFieldMax    = 64
)

func loadGitHub(r *rawGitHub) (*GitHub, error) {
	if r == nil {
		return nil, nil
	}
	g := &GitHub{HelperFallback: r.HelperFallback, Minters: map[string]GHMinter{}}
	switch g.HelperFallback {
	case "":
		g.HelperFallback = "quit"
	case "quit", "askpass":
	default:
		return nil, fmt.Errorf("github: helper_fallback must be \"quit\" or \"askpass\", not %q", r.HelperFallback)
	}
	var err error
	if g.ChangeDefault, err = ghHours("change_default", r.ChangeDefault, 2*time.Hour); err != nil {
		return nil, err
	}
	if g.ChangeMax, err = ghHours("change_max", r.ChangeMax, ghChangeLimit); err != nil {
		return nil, err
	}
	if g.ChangeMax > ghChangeLimit {
		return nil, fmt.Errorf("github: change_max must be at most 12h")
	}
	if g.ChangeDefault > g.ChangeMax {
		return nil, fmt.Errorf("github: change_default %v exceeds change_max %v", g.ChangeDefault, g.ChangeMax)
	}
	names := make([]string, 0, len(r.Minters))
	for n := range r.Minters {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		rm := r.Minters[name]
		if name == "gh" {
			return nil, fmt.Errorf("github minter %q: name is reserved", name)
		}
		if !cfName.MatchString(name) {
			return nil, fmt.Errorf("github minter %q: name must be 1 to 32 characters of a-z, 0-9 and -", name)
		}
		m := GHMinter{
			Name: name, Label: strings.TrimSpace(rm.Label), ClientID: rm.ClientID,
			InstallationID: rm.InstallationID, Account: rm.Account, AccountType: rm.AccountType,
		}
		if m.Label == "" || utf8.RuneCountInString(m.Label) > ghFieldMax {
			return nil, fmt.Errorf("github minter %q: label is required and at most %d characters", name, ghFieldMax)
		}
		if !ghWord(m.ClientID) {
			return nil, fmt.Errorf("github minter %q: client_id is required, without spaces, at most %d characters", name, ghFieldMax)
		}
		if m.InstallationID <= 0 {
			return nil, fmt.Errorf("github minter %q: installation_id is required and positive", name)
		}
		if !ghWord(m.Account) {
			return nil, fmt.Errorf("github minter %q: account is required, without spaces, at most %d characters", name, ghFieldMax)
		}
		if m.AccountType != "User" && m.AccountType != "Organization" {
			return nil, fmt.Errorf("github minter %q: account_type must be \"User\" or \"Organization\"", name)
		}
		g.Minters[name] = m
	}
	return g, nil
}

// ghWord reports whether s can be an identifier GitHub issues: non-empty,
// bounded, with no spaces or control characters.
func ghWord(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= ghFieldMax &&
		strings.IndexFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

// ghHours parses a per-change window bound: whole hours, at least one.
func ghHours(key, s string, def time.Duration) (time.Duration, error) {
	d, err := durOr(key, s, def)
	if err != nil {
		return 0, fmt.Errorf("github: %w", err)
	}
	if d < time.Hour || d%time.Hour != 0 {
		return 0, fmt.Errorf("github: %s must be whole hours, at least 1h", key)
	}
	return d, nil
}
