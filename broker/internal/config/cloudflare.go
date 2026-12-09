package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Cloudflare is the [cloudflare] section of items.toml. A nil *Cloudflare
// means the section is absent; one with no Minters is present but inactive.
type Cloudflare struct {
	// HostLabel names this broker host in the token names it mints.
	HostLabel string
	// Deny adds permission-group names to the built-in deny list.
	Deny []string
	// ChangeDefault and ChangeMax bound a per-change token's lifetime. Both
	// are whole hours, at least one.
	ChangeDefault, ChangeMax time.Duration
	// StoredTags are the 1Password tags on a stored-mode token's item.
	// StoredDefault and StoredMax bound a stored token's lifetime: whole
	// days, at most StoredLimit.
	StoredTags               []string
	StoredDefault, StoredMax time.Duration
	Minters                  map[string]CFMinter
}

// StoredLimit is the longest stored-mode lifetime stored_max may allow.
const StoredLimit = 365 * 24 * time.Hour

// CFMinter is one configured minting token holder. The token itself lives in
// the seal, never in config.
type CFMinter struct {
	Name, Kind, Label, AccountID string
	// MintedIP is the CIDR list minted tokens are filtered to, masked and in
	// order, at most MaxMintedIP long. MintedEgress filters local callers'
	// tokens to this host's public address instead. At most one is set;
	// neither means no filter.
	MintedIP     []string
	MintedEgress bool
}

type rawCloudflare struct {
	HostLabel     string                 `toml:"host_label"`
	Deny          []string               `toml:"deny"`
	ChangeDefault string                 `toml:"change_default"`
	ChangeMax     string                 `toml:"change_max"`
	StoredTags    []string               `toml:"stored_tags"` // nil when absent
	StoredDefault string                 `toml:"stored_default"`
	StoredMax     string                 `toml:"stored_max"`
	Minter        map[string]rawCFMinter `toml:"minter"`
}

type rawCFMinter struct {
	Kind      string `toml:"kind"`
	Label     string `toml:"label"`
	AccountID string `toml:"account_id"`
	MintedIP  any    `toml:"minted_ip"` // nil when absent
}

// cfName is the shape of a host label and a minter name. Both end up in
// token names and audit records.
var cfName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// cfAccountID is a Cloudflare account ID: 32 lowercase hex characters, as
// the scope parser (cfscope) requires.
var cfAccountID = regexp.MustCompile(`^[0-9a-f]{32}$`)

const cfLabelMax = 64

// Active reports whether any minter is configured. A [cloudflare] section
// with none leaves Cloudflare off everywhere: status, the page and lock cf.
func (c *Cloudflare) Active() bool { return c != nil && len(c.Minters) > 0 }

func loadCloudflare(r *rawCloudflare) (*Cloudflare, error) {
	if r == nil {
		return nil, nil
	}
	c := &Cloudflare{HostLabel: r.HostLabel, Minters: map[string]CFMinter{}}
	for _, d := range r.Deny {
		if strings.TrimSpace(d) == "" || strings.IndexFunc(d, unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("cloudflare: deny entries must be permission-group names")
		}
		c.Deny = append(c.Deny, d)
	}
	var err error
	if c.ChangeDefault, err = cfHours("change_default", r.ChangeDefault, 2*time.Hour); err != nil {
		return nil, err
	}
	if c.ChangeMax, err = cfHours("change_max", r.ChangeMax, 12*time.Hour); err != nil {
		return nil, err
	}
	if c.ChangeDefault > c.ChangeMax {
		return nil, fmt.Errorf("cloudflare: change_default %v exceeds change_max %v", c.ChangeDefault, c.ChangeMax)
	}
	if c.StoredDefault, err = cfDays("stored_default", r.StoredDefault, 90*day); err != nil {
		return nil, err
	}
	if c.StoredMax, err = cfDays("stored_max", r.StoredMax, StoredLimit); err != nil {
		return nil, err
	}
	if c.StoredMax > StoredLimit {
		return nil, fmt.Errorf("cloudflare: stored_max must be at most 365d")
	}
	if c.StoredDefault > c.StoredMax {
		return nil, fmt.Errorf("cloudflare: stored_default %dd exceeds stored_max %dd", c.StoredDefault/day, c.StoredMax/day)
	}
	c.StoredTags = []string{"opgate", "cloudflare"}
	if r.StoredTags != nil {
		c.StoredTags = []string{}
		for _, tag := range r.StoredTags {
			if strings.TrimSpace(tag) == "" || strings.IndexFunc(tag, unicode.IsControl) >= 0 || utf8.RuneCountInString(tag) > cfLabelMax {
				return nil, fmt.Errorf("cloudflare: stored_tags entries must be non-empty tags of at most %d characters", cfLabelMax)
			}
			c.StoredTags = append(c.StoredTags, tag)
		}
	}
	names := make([]string, 0, len(r.Minter))
	for n := range r.Minter {
		names = append(names, n)
	}
	sort.Strings(names)
	accounts := map[string]string{}
	for _, name := range names {
		rm := r.Minter[name]
		if !cfName.MatchString(name) {
			return nil, fmt.Errorf("cloudflare minter %q: name must be 1 to 32 characters of a-z, 0-9 and -", name)
		}
		m := CFMinter{Name: name, Kind: rm.Kind, AccountID: rm.AccountID}
		switch rm.Kind {
		case "account":
			if !cfAccountID.MatchString(rm.AccountID) {
				return nil, fmt.Errorf("cloudflare minter %q: kind account needs account_id, 32 lowercase hex characters", name)
			}
			if other, dup := accounts[rm.AccountID]; dup {
				return nil, fmt.Errorf("cloudflare minter %q: one minter per account; %q already holds this account_id", name, other)
			}
			accounts[rm.AccountID] = name
		case "user":
			if rm.AccountID != "" {
				return nil, fmt.Errorf("cloudflare minter %q: kind user takes no account_id", name)
			}
		default:
			return nil, fmt.Errorf("cloudflare minter %q: unknown kind %q (want account or user)", name, rm.Kind)
		}
		m.Label = strings.TrimSpace(rm.Label)
		if m.Label == "" || utf8.RuneCountInString(m.Label) > cfLabelMax {
			return nil, fmt.Errorf("cloudflare minter %q: label is required and at most %d characters", name, cfLabelMax)
		}
		if m.MintedIP, m.MintedEgress, err = parseMintedIP(name, rm.MintedIP); err != nil {
			return nil, err
		}
		c.Minters[name] = m
	}
	if len(c.Minters) > 0 && !cfName.MatchString(c.HostLabel) {
		return nil, fmt.Errorf("cloudflare: host_label is required with a minter, 1 to 32 characters of a-z, 0-9 and -")
	}
	if c.HostLabel != "" && !cfName.MatchString(c.HostLabel) {
		return nil, fmt.Errorf("cloudflare: host_label must be 1 to 32 characters of a-z, 0-9 and -")
	}
	return c, nil
}

// MaxMintedIP bounds a minted_ip list.
const MaxMintedIP = 16

// parseMintedIP reads a minter's minted_ip: absent or "none" for no filter,
// "egress", or a list of CIDRs. Each CIDR is masked to its network.
func parseMintedIP(minter string, v any) (cidrs []string, egress bool, err error) {
	bad := func(format string, a ...any) ([]string, bool, error) {
		return nil, false, fmt.Errorf("cloudflare minter %q: minted_ip "+format, append([]any{minter}, a...)...)
	}
	switch x := v.(type) {
	case nil:
		return nil, false, nil
	case string:
		switch x {
		case "none":
			return nil, false, nil
		case "egress":
			return nil, true, nil
		}
		return bad("%q must be \"none\", \"egress\" or a list of CIDRs", x)
	case []any:
		if len(x) == 0 {
			return bad("is an empty list; use \"none\" for no filter")
		}
		if len(x) > MaxMintedIP {
			return bad("has %d entries, at most %d are allowed", len(x), MaxMintedIP)
		}
		for i, e := range x {
			str, ok := e.(string)
			if !ok {
				return bad("entry %d is not a string", i+1)
			}
			p, perr := netip.ParsePrefix(str)
			if perr != nil {
				return bad("entry %d, %q, is not a CIDR such as 192.0.2.0/24", i+1, str)
			}
			cidrs = append(cidrs, p.Masked().String())
		}
		return cidrs, false, nil
	}
	return bad("must be \"none\", \"egress\" or a list of CIDRs")
}

// cfHours parses a per-change lifetime bound: whole hours, at least one.
func cfHours(key, s string, def time.Duration) (time.Duration, error) {
	d, err := durOr(key, s, def)
	if err != nil {
		return 0, fmt.Errorf("cloudflare: %w", err)
	}
	if d < time.Hour || d%time.Hour != 0 {
		return 0, fmt.Errorf("cloudflare: %s must be whole hours, at least 1h", key)
	}
	return d, nil
}

const day = 24 * time.Hour

// cfDays parses a stored-mode lifetime bound: whole days, at least one.
func cfDays(key, s string, def time.Duration) (time.Duration, error) {
	d, err := durOr(key, s, def)
	if err != nil {
		return 0, fmt.Errorf("cloudflare: %w", err)
	}
	if d < day || d%day != 0 {
		return 0, fmt.Errorf("cloudflare: %s must be whole days, at least 1d", key)
	}
	return d, nil
}
