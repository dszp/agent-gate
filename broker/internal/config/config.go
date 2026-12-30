// Package config loads and validates opgate.toml and items.toml.
package config

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/dszp/agent-gate/broker/internal/manifest"
	"golang.org/x/crypto/ssh"
)

type Origin struct{ Origin, RPID string }

type Tier struct{ Default, Max time.Duration }

type Account struct {
	Name string
	Sets map[string]string // set -> sealed token name
}

type Config struct {
	OpBin, TSHostname, TSStateDir, PushoverUser, BuildSource string
	Origins                                                  []Origin
	AllowedNodes                                             []string
	RequireIDRefs, RequirePRF                                bool
	WaitMax, DenyCooldown, NotifyWindow                      time.Duration
	// ApproveSettle is how long the page holds Approve and Return off after
	// a request arrives once the page has loaded.
	ApproveSettle                    time.Duration
	MaxWaiters, NotifyMax, ReasonMax int
	Tiers                            map[string]Tier
	Accounts                         []Account
	Remotes                          []Remote // sorted by name
}

// Remote maps one kernel-checked caller UID to a remote machine. The daemon
// treats requests from that UID as arriving through an SSH relay.
type Remote struct {
	Name  string
	UID   int
	Label string // shown to the owner on the approval page
}

type Item struct {
	Name, Kind, Label, Ref, Storage, Mode, PublicKey string
	Uses                                             int
	Default, Max                                     time.Duration
	Projects                                         []string
}

type Preset struct {
	Name, Label string
	Items       []string
}

type Items struct {
	Items   map[string]Item
	Presets map[string]Preset
	// Cloudflare is nil when items.toml has no [cloudflare] section.
	Cloudflare *Cloudflare
	// GitHub is nil when items.toml has no [github] section.
	GitHub *GitHub
}

// Wire shapes. Durations arrive as strings so they can use ParseDuration;
// pointers distinguish "absent" from a zero value so defaults apply.
type rawConfig struct {
	OpBin         string               `toml:"op_bin"`
	TSHostname    string               `toml:"ts_hostname"`
	TSStateDir    string               `toml:"ts_state_dir"`
	PushoverUser  string               `toml:"pushover_user"`
	BuildSource   string               `toml:"build_source"`
	AllowedNodes  []string             `toml:"allowed_nodes"`
	RequireIDRefs *bool                `toml:"require_id_refs"`
	RequirePRF    bool                 `toml:"require_prf"`
	WaitMax       string               `toml:"wait_max"`
	DenyCooldown  string               `toml:"deny_cooldown"`
	NotifyWindow  string               `toml:"notify_window"`
	ApproveSettle string               `toml:"approve_settle"`
	MaxWaiters    *int                 `toml:"max_waiters"`
	NotifyMax     *int                 `toml:"notify_max"`
	ReasonMax     *int                 `toml:"reason_max"`
	Origin        []rawOrigin          `toml:"origin"`
	Tier          map[string]rawTier   `toml:"tier"`
	Account       []rawAccount         `toml:"account"`
	Remote        map[string]rawRemote `toml:"remote"`
}

type rawRemote struct {
	UID   *int   `toml:"uid"`
	Label string `toml:"label"`
}

type rawOrigin struct {
	Origin string `toml:"origin"`
	RPID   string `toml:"rp_id"`
}

type rawTier struct {
	Default string `toml:"default"`
	Max     string `toml:"max"`
}

type rawAccount struct {
	Name string            `toml:"name"`
	Sets map[string]string `toml:"sets"`
}

type rawItems struct {
	Item       map[string]rawItem   `toml:"item"`
	Preset     map[string]rawPreset `toml:"preset"`
	Cloudflare *rawCloudflare       `toml:"cloudflare"`
	GitHub     *rawGitHub           `toml:"github"`
}

type rawItem struct {
	Kind      string   `toml:"kind"`
	Label     string   `toml:"label"`
	Ref       string   `toml:"ref"`
	Storage   string   `toml:"storage"`
	PublicKey string   `toml:"public_key"`
	Mode      string   `toml:"mode"`
	Uses      int      `toml:"uses"`
	Default   string   `toml:"default"`
	Max       string   `toml:"max"`
	Projects  []string `toml:"projects"`
}

type rawPreset struct {
	Label string   `toml:"label"`
	Items []string `toml:"items"`
}

// defaultTiers is the allow-list of tier names and their defaults.
var defaultTiers = map[string]Tier{
	"arm":  {10 * time.Hour, 24 * time.Hour},
	"open": {2 * time.Hour, 12 * time.Hour},
}

func tierNames() string {
	n := make([]string, 0, len(defaultTiers))
	for k := range defaultTiers {
		n = append(n, k)
	}
	sort.Strings(n)
	return strings.Join(n, " or ")
}

// Load reads and validates both files. Absent keys take their defaults.
func Load(opgatePath, itemsPath string) (*Config, *Items, error) {
	cfg, err := loadConfig(opgatePath)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", opgatePath, err)
	}
	items, err := loadItems(itemsPath)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", itemsPath, err)
	}
	return cfg, items, nil
}

// LoadCandidate overlays a single file snapshot on the installed configuration.
func LoadCandidate(opgatePath, itemsPath, kind string, data []byte) (*Config, *Items, error) {
	var cfg *Config
	var items *Items
	var err error
	switch kind {
	case "opgate":
		cfg, err = loadConfig(opgatePath, data)
		if err == nil {
			items, err = loadItems(itemsPath)
		}
	case "items":
		cfg, err = loadConfig(opgatePath)
		if err == nil {
			items, err = loadItems(itemsPath, data)
		}
	default:
		err = fmt.Errorf("unknown config kind %q", kind)
	}
	return cfg, items, err
}

func decodeStrict(path string, v any, snapshot ...[]byte) error {
	var md toml.MetaData
	var err error
	if len(snapshot) != 0 {
		md, err = toml.Decode(string(snapshot[0]), v)
	} else {
		md, err = toml.DecodeFile(path, v)
	}
	if err != nil {
		return err
	}
	if u := md.Undecoded(); len(u) > 0 {
		return fmt.Errorf("unknown key %q", u[0].String())
	}
	return nil
}

// durOr parses s, or returns def when s is empty.
func durOr(key, s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}

func loadConfig(path string, snapshot ...[]byte) (*Config, error) {
	var r rawConfig
	if err := decodeStrict(path, &r, snapshot...); err != nil {
		return nil, err
	}
	c := &Config{
		OpBin: "/usr/bin/op", TSHostname: r.TSHostname, TSStateDir: r.TSStateDir,
		PushoverUser: r.PushoverUser, BuildSource: r.BuildSource,
		AllowedNodes: r.AllowedNodes, RequirePRF: r.RequirePRF,
		RequireIDRefs: true, MaxWaiters: 3, NotifyMax: 10, ReasonMax: 300,
		Tiers: map[string]Tier{},
	}
	for name, t := range defaultTiers {
		c.Tiers[name] = t
	}
	if r.OpBin != "" {
		c.OpBin = r.OpBin
	}
	if !filepath.IsAbs(c.OpBin) {
		return nil, fmt.Errorf("op_bin must be an absolute path")
	}
	if r.RequireIDRefs != nil {
		c.RequireIDRefs = *r.RequireIDRefs
	}
	if r.MaxWaiters != nil {
		c.MaxWaiters = *r.MaxWaiters
	}
	if r.NotifyMax != nil {
		c.NotifyMax = *r.NotifyMax
	}
	if r.ReasonMax != nil {
		c.ReasonMax = *r.ReasonMax
	}
	for name, v := range map[string]int{"max_waiters": c.MaxWaiters, "notify_max": c.NotifyMax, "reason_max": c.ReasonMax} {
		if v < 1 {
			return nil, fmt.Errorf("%s must be at least 1", name)
		}
	}
	var err error
	if c.WaitMax, err = durOr("wait_max", r.WaitMax, 10*time.Minute); err != nil {
		return nil, err
	}
	if c.WaitMax > 10*time.Minute {
		// The client holds a --once connection about 10.5 minutes; a longer
		// server wait would outlive it.
		return nil, fmt.Errorf("wait_max must be at most 10m")
	}
	if c.DenyCooldown, err = durOr("deny_cooldown", r.DenyCooldown, 5*time.Minute); err != nil {
		return nil, err
	}
	if c.NotifyWindow, err = durOr("notify_window", r.NotifyWindow, 10*time.Minute); err != nil {
		return nil, err
	}
	c.ApproveSettle = 2 * time.Second
	if r.ApproveSettle != "" {
		// Seconds, unlike the other durations: Go syntax such as "2s" or "1500ms".
		if c.ApproveSettle, err = time.ParseDuration(r.ApproveSettle); err != nil || !strings.HasSuffix(r.ApproveSettle, "s") ||
			c.ApproveSettle < time.Second || c.ApproveSettle > 5*time.Second {
			return nil, fmt.Errorf("approve_settle must be a duration from 1s to 5s, such as \"2s\"")
		}
	}
	seenOrigins := map[string]bool{}
	for _, o := range r.Origin {
		if o.RPID == "" || o.Origin != "https://"+o.RPID {
			return nil, fmt.Errorf("origin must equal https:// followed by rp_id")
		}
		if seenOrigins[o.RPID] {
			return nil, fmt.Errorf("duplicate approval origin %q", o.Origin)
		}
		seenOrigins[o.RPID] = true
		c.Origins = append(c.Origins, Origin{o.Origin, o.RPID})
	}
	for name, rt := range r.Tier {
		if _, ok := c.Tiers[name]; !ok {
			return nil, fmt.Errorf("unknown tier %q (want %s)", name, tierNames())
		}
		t := c.Tiers[name]
		if t.Default, err = durOr("tier."+name+".default", rt.Default, t.Default); err != nil {
			return nil, err
		}
		if t.Max, err = durOr("tier."+name+".max", rt.Max, t.Max); err != nil {
			return nil, err
		}
		if t.Default <= 0 || t.Max <= 0 || t.Default > t.Max {
			return nil, fmt.Errorf("tier %q: need 0 < default <= max", name)
		}
		c.Tiers[name] = t
	}
	accounts := map[string]bool{}
	for _, a := range r.Account {
		if !accountName.MatchString(a.Name) || accounts[a.Name] {
			return nil, fmt.Errorf("invalid or duplicate account name %q", a.Name)
		}
		accounts[a.Name] = true
		for set := range a.Sets {
			if set != "project" && set != "sensitive" && set != "shared" {
				return nil, fmt.Errorf("account %q: unknown set %q (want project, sensitive or shared)", a.Name, set)
			}
		}
		c.Accounts = append(c.Accounts, Account{a.Name, a.Sets})
	}
	if c.Remotes, err = loadRemotes(r.Remote); err != nil {
		return nil, err
	}
	return c, nil
}

// RemoteName is the shape of a remote's name. It becomes part of project
// keys (remote:<name>:<label>) and of the relay's system user, so it carries
// no ":" and no case.
var RemoteName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

const remoteLabelMax = 64

// reservedRemoteName is the page's tab id for this host (tab-this-host in
// app.js); a remote by that name would share the id.
const reservedRemoteName = "this-host"

func loadRemotes(raw map[string]rawRemote) ([]Remote, error) {
	var out []Remote
	uids := map[int]string{}
	for name, rr := range raw {
		if !RemoteName.MatchString(name) {
			return nil, fmt.Errorf("remote %q: name must be 1 to 32 characters of a-z, 0-9 and -", name)
		}
		if name == reservedRemoteName {
			return nil, fmt.Errorf("remote %q: name is reserved for this host", name)
		}
		if rr.UID == nil || *rr.UID < 0 {
			return nil, fmt.Errorf("remote %q: uid is required and must not be negative", name)
		}
		if other, dup := uids[*rr.UID]; dup {
			return nil, fmt.Errorf("remote %q: uid %d already belongs to %q", name, *rr.UID, other)
		}
		uids[*rr.UID] = name
		rr.Label = strings.TrimSpace(rr.Label)
		if rr.Label == "" || utf8.RuneCountInString(rr.Label) > remoteLabelMax {
			return nil, fmt.Errorf("remote %q: label is required and at most %d characters", name, remoteLabelMax)
		}
		out = append(out, Remote{Name: name, UID: *rr.UID, Label: rr.Label})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	// The passkey confirmation names a machine by label, so two machines
	// must not read the same.
	labels := map[string]string{}
	for _, r := range out {
		key := strings.ToLower(strings.TrimSpace(r.Label))
		if other, dup := labels[key]; dup {
			return nil, fmt.Errorf("remote %q: label %q is already used by %q", r.Name, r.Label, other)
		}
		labels[key] = r.Name
	}
	return out, nil
}

// splitRemoteProject splits remote:<name>:<rest>.
func splitRemoteProject(p string) (name, rest string, ok bool) {
	after, ok := strings.CutPrefix(p, "remote:")
	if !ok {
		return "", "", false
	}
	return strings.Cut(after, ":")
}

// validProjectEntry reports whether an item's projects entry has a form the
// matcher understands: "*", an absolute path, or either of those scoped to a
// remote as remote:<name>:*, remote:<name>:/<path>. Whether the remote exists
// is the daemon's check, since config and items load separately.
func validProjectEntry(p string) bool {
	if p == "*" || strings.HasPrefix(p, "/") {
		return true
	}
	name, rest, ok := splitRemoteProject(p)
	return ok && RemoteName.MatchString(name) && (rest == "*" || strings.HasPrefix(rest, "/"))
}

// RemoteOfProject returns the remote name an items projects entry scopes to,
// or "" for a local entry.
func RemoteOfProject(p string) string {
	name, _, _ := splitRemoteProject(p)
	return name
}

func loadItems(path string, snapshot ...[]byte) (*Items, error) {
	var r rawItems
	if err := decodeStrict(path, &r, snapshot...); err != nil {
		return nil, err
	}
	out := &Items{Items: map[string]Item{}, Presets: map[string]Preset{}}
	var err error
	if out.Cloudflare, err = loadCloudflare(r.Cloudflare); err != nil {
		return nil, err
	}
	if out.GitHub, err = loadGitHub(r.GitHub); err != nil {
		return nil, err
	}
	for name, ri := range r.Item {
		it := Item{
			Name: name, Kind: ri.Kind, Label: ri.Label, Ref: ri.Ref,
			Storage: ri.Storage, PublicKey: ri.PublicKey, Mode: ri.Mode, Uses: ri.Uses, Projects: ri.Projects,
		}
		if it.Mode == "" {
			it.Mode = "window"
			if it.Kind == "git-sign" {
				it.Mode = "per-use"
			}
		}
		if it.Default, err = durOr("default", ri.Default, 0); err != nil {
			return nil, fmt.Errorf("item %q: %w", name, err)
		}
		if it.Max, err = durOr("max", ri.Max, 0); err != nil {
			return nil, fmt.Errorf("item %q: %w", name, err)
		}
		if err := validateItem(it); err != nil {
			return nil, fmt.Errorf("item %q: %w", name, err)
		}
		for _, p := range it.Projects {
			if !validProjectEntry(p) {
				return nil, fmt.Errorf("item %q: projects entry %q must be \"*\", an absolute path, remote:<name>:* or remote:<name>:/<path>", name, p)
			}
		}
		out.Items[name] = it
	}
	// Two op-ref items for one 1Password item would make classification
	// ambiguous, so identity must be unique.
	seen := map[[2]string]string{}
	names := make([]string, 0, len(out.Items))
	for n := range out.Items {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		it := out.Items[n]
		if it.Kind != "op-ref" {
			continue
		}
		r, _ := manifest.ParseRef(it.Ref) // validated in validateItem
		id := [2]string{r.Vault, r.Item}
		if other, dup := seen[id]; dup {
			return nil, fmt.Errorf("item %q: same vault and item as %q", n, other)
		}
		seen[id] = n
	}
	for name, rp := range r.Preset {
		for _, in := range rp.Items {
			if _, ok := out.Items[in]; !ok {
				return nil, fmt.Errorf("preset %q: unknown item %q", name, in)
			}
		}
		out.Presets[name] = Preset{Name: name, Label: rp.Label, Items: rp.Items}
	}
	return out, nil
}

var accountName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

var sshGroupName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func validateItem(it Item) error {
	switch it.Name {
	case "arm", "open", "all", "cf", "gh":
		return fmt.Errorf("reserved item name")
	}
	switch it.Kind {
	case "git-sign":
		return validateGitSign(it)
	case "ssh-group":
		if !sshGroupName.MatchString(it.Name) {
			return fmt.Errorf("invalid SSH group name")
		}
		switch it.Storage {
		case "", "sealed":
		case "vault":
			ref, err := manifest.ParseRef(it.Ref)
			if err != nil || !ref.HasIDPath() {
				return fmt.Errorf("SSH group ref must name the vault and item by ID, not by name")
			}
			if _, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(it.PublicKey)); err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
				return fmt.Errorf("vault-backed SSH group needs one public_key")
			}
		default:
			return fmt.Errorf("unknown SSH group storage %q", it.Storage)
		}
	case "op-ref":
		if it.Ref == "" {
			return fmt.Errorf("kind op-ref needs ref")
		}
		r, err := manifest.ParseRef(it.Ref)
		if err != nil {
			return fmt.Errorf("ref: %w", err)
		}
		if !r.HasIDPath() {
			return fmt.Errorf("ref must name the vault and item by ID, not by name")
		}
	default:
		return fmt.Errorf("unknown kind %q (want ssh-group, op-ref or git-sign)", it.Kind)
	}
	switch it.Mode {
	case "window", "per-use":
	case "budget":
		if it.Uses <= 0 {
			return fmt.Errorf("mode budget needs uses > 0")
		}
	default:
		return fmt.Errorf("unknown mode %q (want window, budget or per-use)", it.Mode)
	}
	if it.Mode != "budget" && it.Uses != 0 {
		return fmt.Errorf("uses is only valid with mode budget")
	}
	if it.Default <= 0 || it.Max <= 0 {
		return fmt.Errorf("default and max are required")
	}
	if it.Default > it.Max {
		return fmt.Errorf("default %v exceeds max %v", it.Default, it.Max)
	}
	return nil
}

// validateGitSign checks a git-sign item. Its key is sealed locally like a
// sealed SSH group's, and every signature is approved on its own: there is no
// window or budget, so default, max and uses have nothing to set and are
// refused rather than silently ignored. It has no projects list because the
// owner's approval of each tag, not the caller's project, is the gate.
func validateGitSign(it Item) error {
	if !sshGroupName.MatchString(it.Name) {
		return fmt.Errorf("invalid git-sign item name")
	}
	if it.Storage != "sealed" {
		return fmt.Errorf("git-sign needs storage = \"sealed\"")
	}
	if it.Mode != "per-use" {
		return fmt.Errorf("git-sign is always per-use; remove mode %q", it.Mode)
	}
	switch {
	case it.Uses != 0:
		return fmt.Errorf("git-sign takes no uses")
	case it.Default != 0 || it.Max != 0:
		return fmt.Errorf("git-sign takes no default or max: each signature is approved on its own")
	case it.Ref != "" || it.PublicKey != "":
		return fmt.Errorf("git-sign takes no ref or public_key: the key is sealed by opgate-admin ssh-new or ssh-import")
	case len(it.Projects) != 0:
		return fmt.Errorf("git-sign takes no projects: the owner approves each signature")
	}
	return nil
}

// ValidateFile validates a staged config file independently of the daemon.
func ValidateFile(kind, path string) error {
	switch kind {
	case "opgate":
		_, err := loadConfig(path)
		return err
	case "items":
		_, err := loadItems(path)
		return err
	default:
		return fmt.Errorf("unknown config kind %q", kind)
	}
}
