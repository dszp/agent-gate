package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// Test hooks: the daemon's own UID and the system user lookup.
var (
	daemonUID  = os.Getuid
	lookupUser = user.LookupId
)

// remoteUserPrefix names the system user behind each remote. The daemon has
// no record of which UID is the owner's; this naming rule is what keeps the
// owner's own account out of the remote map.
const remoteUserPrefix = "opgate-r-"

// remoteMap indexes remotes by UID.
func remoteMap(rs []config.Remote) map[int]config.Remote {
	m := make(map[int]config.Remote, len(rs))
	for _, r := range rs {
		m[r.UID] = r
	}
	return m
}

// remoteFor reports the remote a caller UID belongs to. The caller holds b.mu.
func (b *broker) remoteFor(uid int) (config.Remote, bool) {
	r, ok := b.remotes[uid]
	return r, ok
}

// remoteRevoked reports whether the remote entry a request was mapped to at
// entry is no longer configured exactly as it was. Handle maps the caller
// once and then works without b.mu (manifest load, ref resolution); a reload
// in that window withdraws the remote's rows before this request queues its
// own, so every path re-checks here, under b.mu, right before it queues or
// merges a row. A zero entry is a local caller and is never revoked.
func (b *broker) remoteRevoked(entry config.Remote) bool {
	return entry != (config.Remote{}) && b.remotes[entry.UID] != entry
}

// originBind is the digest of a caller's remote entry, stored with what
// GitHub grants it (store.GHScopeApproval.OriginBind and the like) and
// required to match when serving: a machine configured under a name once
// used by another, even while the broker was stopped, has another entry
// and inherits nothing. A local caller (zero entry) binds to "".
func originBind(entry config.Remote) string {
	if entry == (config.Remote{}) {
		return ""
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q\x00%d\x00%q", entry.Name, entry.UID, entry.Label))
	return hex.EncodeToString(sum[:])
}

// remoteEntry returns the remote currently configured as name. The caller
// holds b.mu.
func (b *broker) remoteEntry(name string) (config.Remote, bool) {
	i := slices.IndexFunc(b.cfg.Remotes, func(r config.Remote) bool { return r.Name == name })
	if i < 0 {
		return config.Remote{}, false
	}
	return b.cfg.Remotes[i], true
}

// errRemoteRevoked is the refusal for remoteRevoked.
func errRemoteRevoked() rpc.Resp { return failure("unsupported", "remote machine not configured") }

// remoteDenyKey scopes a deny cooldown to the origin that asked, so denying a
// remote's request does not cool down the same action for local callers (or
// the reverse). Rows with a project are already scoped by it; this is for the
// project-less action and unlock rows. Set and check both go through it.
func remoteDenyKey(origin, key string) string {
	if origin == "" {
		return key
	}
	return "remote:" + origin + ":" + key
}

// remoteLabel returns the display label for a remote name, or the name when
// the config no longer lists it. The caller holds b.mu.
func (b *broker) remoteLabel(name string) string {
	for _, r := range b.cfg.Remotes {
		if r.Name == name {
			return r.Label
		}
	}
	return name
}

// validateRemoteUsers refuses a remote map that could cover a real account:
// root, the daemon's own UID, or any user not named opgate-r-<name>.
func validateRemoteUsers(rs []config.Remote, self int, lookup func(uid string) (*user.User, error)) error {
	for _, r := range rs {
		if r.UID == 0 || r.UID == self {
			return fmt.Errorf("remote %q: uid %d is root or the daemon's own", r.Name, r.UID)
		}
		u, err := lookup(strconv.Itoa(r.UID))
		if err != nil {
			return fmt.Errorf("remote %q: uid %d: %w", r.Name, r.UID, err)
		}
		if want := remoteUserPrefix + r.Name; u.Username != want {
			return fmt.Errorf("remote %q: uid %d belongs to %q, not %q", r.Name, r.UID, u.Username, want)
		}
	}
	return nil
}

// validateRemoteItems refuses an item that lists a remote the config lacks.
func validateRemoteItems(cfg *config.Config, items *config.Items) error {
	known := map[string]bool{}
	for _, r := range cfg.Remotes {
		known[r.Name] = true
	}
	for name, it := range items.Items {
		for _, p := range it.Projects {
			if rn := config.RemoteOfProject(p); rn != "" && !known[rn] {
				return fmt.Errorf("item %q: projects entry %q names remote %q, which opgate.toml does not define", name, p, rn)
			}
		}
	}
	return nil
}

// validateRemotes runs both load-time remote checks.
func validateRemotes(cfg *config.Config, items *config.Items) error {
	if err := validateRemoteUsers(cfg.Remotes, daemonUID(), lookupUser); err != nil {
		return err
	}
	return validateRemoteItems(cfg, items)
}

var errRelativeLabel = errors.New("project label must be an absolute path")

// projectKey is the identity a project carries through approvals, items and
// pending rows. A remote's labels are paths on another machine, so its key
// is prefixed with the remote's name and cannot collide with a local path or
// another remote's. It applies after the wire's 256-rune cap on the label, so
// the key may be longer than that.
func projectKey(caller audit.Caller, label string) (string, error) {
	if !strings.HasPrefix(label, "/") {
		return "", errRelativeLabel
	}
	if caller.Remote != "" {
		return "remote:" + caller.Remote + ":" + label, nil
	}
	return label, nil
}

// unmappedRemote returns why uid is refused, or "" when it may proceed as a
// local caller. An opgate-r-* relay user that opgate.toml no longer maps is
// refused: socket access is by group, not by an allowlist, so deleting a
// [remote.*] entry would otherwise turn that machine into a local caller. It
// fails closed: a UID with no passwd entry is refused too, since it cannot be
// shown not to be a relay user. The daemon's own UID is exempt. The caller
// must not hold b.mu.
func (b *broker) unmappedRemote(uid int) string {
	if uid == daemonUID() {
		return ""
	}
	b.mu.Lock()
	name, ok := b.userNames[uid]
	b.mu.Unlock()
	if !ok {
		u, err := lookupUser(strconv.Itoa(uid))
		if err != nil {
			return "caller account unknown"
		}
		name = u.Username
		b.mu.Lock()
		if b.userNames == nil {
			b.userNames = map[int]string{}
		}
		b.userNames[uid] = name
		b.mu.Unlock()
	}
	if strings.HasPrefix(name, remoteUserPrefix) {
		return "remote machine not configured"
	}
	return ""
}

// withdrawRemoteRequests answers not_approved to every connection waiting on
// a row whose origin is gone or changed, and removes those rows. Otherwise an
// approval after the [remote.*] entry is removed would still serve the old
// connection, and its rows would sit on the page with nothing to serve. An
// origin that no configured remote names (a row left from an earlier config)
// is withdrawn too. Needs b.mu.
func (b *broker) withdrawRemoteRequests(remotes []config.Remote, changed map[string]bool) {
	names := map[string]bool{}
	for _, r := range remotes {
		names[r.Name] = true
	}
	removed := false
	for _, row := range b.store.Pending() {
		if row.Origin == "" || (names[row.Origin] && !changed[row.Origin]) {
			continue
		}
		b.answer(row.ID, "not_approved", false)
		if err := b.store.RemovePending(row.ID); err != nil {
			b.log(audit.Event{Type: "config-reload", Result: "error", Detail: "withdraw request " + row.ID + ": " + err.Error()})
			continue
		}
		b.settle(row.ID, outcomeExpired)
		removed = true
	}
	if removed {
		b.scheduleDisplay(false)
	}
}

// hostname is a test hook: the machine's host name.
var hostname = os.Hostname

// ghNoProjectKey is the project key a GitHub per-change request made
// outside any project is bound to: "user:<uid>@<host>" for a caller on this
// host, "remote:<name>:user" for a remote machine. Only the same caller
// gets the token: another local user has another UID, and a remote machine,
// though its relay runs under a local UID, is keyed by its name instead.
// The host label is the first label of the host name, reduced to
// [a-z0-9-]; it only makes the key readable on the page.
func ghNoProjectKey(caller audit.Caller) string {
	if caller.Remote != "" {
		return "remote:" + caller.Remote + ":user"
	}
	label := "local"
	if h, err := hostname(); err == nil {
		h, _, _ = strings.Cut(strings.ToLower(h), ".")
		h = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
				return r
			}
			return -1
		}, h)
		if h != "" {
			label = h
		}
	}
	return "user:" + strconv.Itoa(caller.UID) + "@" + label
}
