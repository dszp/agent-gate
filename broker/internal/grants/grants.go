// Package grants holds what is unlocked right now and until when. It is pure
// in-memory state with an injectable clock. Every query compares the stored
// expiry against clock.Now(), so a late or missing timer never serves an
// expired grant; Sweep only tidies storage and notifies observers.
package grants

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dszp/agent-gate/broker/internal/config"
)

// OnceTTL is how long a one-time grant stays usable.
const OnceTTL = 10 * time.Minute

type Clock interface{ Now() time.Time }

// Unlock is a request to open tiers and items. A zero Arm or Open leaves that
// tier unchanged; Items durations must be positive.
type Unlock struct {
	Arm      time.Duration
	Open     time.Duration
	OpenSets []string // "shared" | "project"; replaces the open sets when Open > 0
	// RemoteOpen opens a window for each named remote machine, independent of
	// this host's (Open). Every entry needs a positive duration and a set;
	// the names are checked against the configured remotes by the caller,
	// since grants does not hold the config.
	RemoteOpen map[string]OpenSel
	Items      map[string]time.Duration
}

// OpenSel is one remote machine's open window request.
type OpenSel struct {
	Duration time.Duration
	Sets     []string
}

// Status is a point-in-time view. A zero time means locked. Open and
// OpenSets are this host's window; RemoteOpen holds each remote machine's.
type Status struct {
	Arm, Open  time.Time
	OpenSets   []string
	RemoteOpen map[string]OpenStatus `json:",omitempty"`
	Items      map[string]time.Time
	Budgets    map[string]int // remaining uses, budget-mode items only
}

type OpenStatus struct {
	Until time.Time
	Sets  []string
}

// For is the view one origin's caller gets: its own window in Open and
// OpenSets, and no other origin's window.
func (st Status) For(origin string) Status {
	out := st
	out.RemoteOpen = nil
	if origin != "" {
		w := st.RemoteOpen[origin]
		out.Open, out.OpenSets = w.Until, w.Sets
	}
	return out
}

// openWindow is one origin's open grant.
type openWindow struct {
	until time.Time
	sets  map[string]bool
}

type State struct {
	clock    Clock
	onChange func()

	mu        sync.Mutex
	arm       time.Time
	open      map[string]openWindow // by origin; "" is this host
	items     map[string]time.Time
	budgets   map[string]int
	once      map[string]time.Time
	serial    uint64
	instances map[Target]uint64
	// armEpoch counts arm windows that have ended: it moves whenever a
	// non-zero arm is lapsed, swept or locked, and never when a live arm is
	// extended. allEpoch counts Lock(All()) calls. Cloudflare tokens record
	// both at mint time, so a bump marks every token minted before it. Both
	// start at a random value per boot, so a record written before a restart
	// never matches an epoch of this one.
	armEpoch, allEpoch uint64
}

// New returns an empty State. onChange (may be nil) is called after visible
// state changes, never while the internal lock is held.
func New(clock Clock, onChange func()) *State {
	return &State{
		armEpoch:  randEpoch(),
		allEpoch:  randEpoch(),
		clock:     clock,
		onChange:  onChange,
		open:      map[string]openWindow{},
		items:     map[string]time.Time{},
		budgets:   map[string]int{},
		once:      map[string]time.Time{},
		instances: map[Target]uint64{},
	}
}

func (s *State) notify(changed bool) {
	if changed && s.onChange != nil {
		s.onChange()
	}
}

func live(exp, now time.Time) bool { return Live(exp, now) }

// Live reports whether a grant ending at exp is still live at now. Go
// compares two times by their monotonic readings when both have one, and on
// Linux that clock stops while the machine is suspended or its VM paused, so
// a grant would outlive the end time the owner was shown by the length of
// the pause. A grant is live only while both readings say so: the wall
// reading ends it at the time shown, and the monotonic reading keeps a wall
// clock stepped back from extending it.
func Live(exp, now time.Time) bool { return now.Before(exp) && now.Round(0).Before(exp.Round(0)) }

// Apply validates u against the configured maxima and, if everything is
// valid, sets each expiry to now+d. On any error nothing changes.
func (s *State) Apply(u Unlock, tiers map[string]config.Tier, items map[string]config.Item) error {
	if u.Arm < 0 || u.Open < 0 {
		return fmt.Errorf("negative duration")
	}
	if u.Arm > 0 {
		if t, ok := tiers["arm"]; !ok || u.Arm > t.Max {
			return fmt.Errorf("arm duration %s exceeds max %s", u.Arm, tiers["arm"].Max)
		}
	}
	if err := checkOpen(u.Open, u.OpenSets, tiers); err != nil {
		return err
	}
	for name, o := range u.RemoteOpen {
		if name == "" {
			return fmt.Errorf("remote open needs a machine name")
		}
		if o.Duration <= 0 {
			return fmt.Errorf("open access for %s: duration must be positive", name)
		}
		if err := checkOpen(o.Duration, o.Sets, tiers); err != nil {
			return fmt.Errorf("open access for %s: %w", name, err)
		}
	}
	for name, d := range u.Items {
		it, ok := items[name]
		if !ok {
			return fmt.Errorf("unknown item %q", name)
		}
		if it.Mode == "per-use" {
			return fmt.Errorf("item %q is per-use; approve each use", name)
		}
		if d <= 0 {
			return fmt.Errorf("item %q: duration must be positive", name)
		}
		if d > it.Max {
			return fmt.Errorf("item %q: duration %s exceeds max %s", name, d, it.Max)
		}
	}

	s.mu.Lock()
	now := s.clock.Now()
	changed := false
	if u.Arm > 0 {
		if !s.arm.IsZero() && !live(s.arm, now) {
			s.armEpoch++ // the old window lapsed unnoticed; this is a new one
		}
		s.arm = now.Add(u.Arm)
		s.replace(Tier("arm"))
		changed = true
	}
	if u.Open > 0 {
		s.setOpen("", now.Add(u.Open), u.OpenSets)
		changed = true
	}
	for name, o := range u.RemoteOpen {
		s.setOpen(name, now.Add(o.Duration), o.Sets)
		changed = true
	}
	for name, d := range u.Items {
		s.items[name] = now.Add(d)
		s.replace(Item(name))
		if items[name].Mode == "budget" {
			s.budgets[name] = items[name].Uses
		} else {
			delete(s.budgets, name)
		}
		changed = true
	}
	s.mu.Unlock()
	s.notify(changed)
	return nil
}

// checkOpen validates one open window: a positive duration within the open
// tier's max needs at least one set, and only shared and project can open.
func checkOpen(d time.Duration, sets []string, tiers map[string]config.Tier) error {
	for _, set := range sets {
		if set != "shared" && set != "project" {
			return fmt.Errorf("unknown open set %q", set)
		}
	}
	if d > 0 {
		if t, ok := tiers["open"]; !ok || d > t.Max {
			return fmt.Errorf("open duration %s exceeds max %s", d, tiers["open"].Max)
		}
		if len(sets) == 0 {
			return fmt.Errorf("open requires at least one set")
		}
	}
	return nil
}

// setOpen replaces origin's window, so in-flight work under the old one is
// cancelled (its lease no longer matches). It needs s.mu.
func (s *State) setOpen(origin string, until time.Time, sets []string) {
	w := openWindow{until: until, sets: map[string]bool{}}
	for _, set := range sets {
		w.sets[set] = true
	}
	s.open[origin] = w
	s.replace(OpenTier(origin))
}

// ArmState returns when the arm ends (zero when it is not live) and the two
// epochs. The arm epoch changes each time an arm window ends or is locked, so
// a re-arm while armed keeps it. An arm that has lapsed but not yet been swept
// already reports the epoch that Sweep, Lock or the next Apply will produce,
// so epoch equality alone decides whether a token is still valid.
func (s *State) ArmState() (until time.Time, armEpoch, allEpoch uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	armEpoch = s.armEpoch
	switch {
	case live(s.arm, s.clock.Now()):
		until = s.arm
	case !s.arm.IsZero():
		armEpoch++
	}
	return until, armEpoch, s.allEpoch
}

// randEpoch seeds an epoch. A failing system random source is not
// survivable for the broker, which needs it for every request ID too.
func randEpoch() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("grants: no system randomness: " + err.Error())
	}
	return binary.LittleEndian.Uint64(b[:])
}

func (s *State) Armed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return live(s.arm, s.clock.Now())
}

// OpenFor reports whether origin's own window is open for set. origin is ""
// for this host or a remote machine's name; no other origin's window counts.
func (s *State) OpenFor(origin, set string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.open[origin]
	return ok && live(w.until, s.clock.Now()) && w.sets[set]
}

func (s *State) ItemUnlocked(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.itemLive(name, s.clock.Now())
}

func (s *State) itemLive(name string, now time.Time) bool {
	exp, ok := s.items[name]
	return ok && live(exp, now)
}

// SetBudget sets the remaining uses for an item. n <= 0 locks the item.
func (s *State) SetBudget(item string, n int) {
	s.mu.Lock()
	changed := false
	if n <= 0 {
		_, had := s.items[item]
		delete(s.items, item)
		delete(s.budgets, item)
		changed = had
	} else {
		s.budgets[item] = n
	}
	s.mu.Unlock()
	s.notify(changed)
}

// UseBudget consumes one use. It returns false and changes nothing if the
// item is not unlocked or has no uses left. Taking the last use locks the item.
func (s *State) UseBudget(item string) bool {
	s.mu.Lock()
	if !s.itemLive(item, s.clock.Now()) || s.budgets[item] <= 0 {
		s.mu.Unlock()
		return false
	}
	s.budgets[item]--
	if s.budgets[item] == 0 {
		delete(s.budgets, item)
		delete(s.items, item)
	}
	s.mu.Unlock()
	s.notify(true)
	return true
}

func (s *State) BudgetLeft(item string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.itemLive(item, s.clock.Now()) {
		return 0
	}
	return s.budgets[item]
}

// Target identifies a tier, item, or all grants independently of its name.
type Target struct{ Kind, Name string }

func Tier(name string) Target { return Target{"tier", name} }

// OpenTier is the lease and lock target of origin's open window. This host's
// stays Tier("open"), so existing selectors and audit records are unchanged.
func OpenTier(origin string) Target {
	if origin == "" {
		return Tier("open")
	}
	return Tier("open:" + origin)
}

// openOrigin reports which origin's window target names, if any.
func openOrigin(target Target) (string, bool) {
	if target.Kind != "tier" {
		return "", false
	}
	if target.Name == "open" {
		return "", true
	}
	origin, ok := strings.CutPrefix(target.Name, "open:")
	return origin, ok && origin != ""
}
func Item(name string) Target { return Target{"item", name} }
func All() Target             { return Target{"all", ""} }

// LockTarget interprets the selectors used by the command line and page.
func LockTarget(name string) Target {
	switch name {
	case "", "all":
		return All()
	case "arm", "open":
		return Tier(name)
	case "cf":
		// Cloudflare tokens: the daemon deletes them; grants are untouched.
		return Target{Kind: "cf"}
	case "gh":
		// GitHub tokens: the daemon revokes them; grants are untouched.
		return Target{Kind: "gh"}
	default:
		return Item(name)
	}
}

type Lease struct {
	ID     uint64
	Expiry time.Time
}

func (s *State) replace(target Target) {
	s.serial++
	s.instances[target] = s.serial
}

func (s *State) Lease(target Target) Lease {
	s.mu.Lock()
	defer s.mu.Unlock()
	var expiry time.Time
	if origin, ok := openOrigin(target); ok {
		expiry = s.open[origin].until
	} else if target == Tier("arm") {
		expiry = s.arm
	} else if target.Kind == "item" {
		expiry = s.items[target.Name]
	}
	return Lease{s.instances[target], expiry}
}

// Lock clears the explicitly selected grant and invalidates its instance.
func (s *State) Lock(target Target) bool {
	s.mu.Lock()
	changed := false
	switch target {
	case All():
		changed = !s.arm.IsZero() || len(s.open) > 0 || len(s.items) > 0 || len(s.once) > 0
		if !s.arm.IsZero() {
			s.armEpoch++
		}
		s.allEpoch++
		s.arm = time.Time{}
		clear(s.open)
		clear(s.items)
		clear(s.budgets)
		clear(s.once)
		clear(s.instances)
	case Tier("arm"):
		changed = !s.arm.IsZero()
		if changed {
			s.armEpoch++
		}
		s.arm = time.Time{}
	default:
		if origin, ok := openOrigin(target); ok {
			_, changed = s.open[origin]
			delete(s.open, origin)
		} else if target.Kind == "item" {
			_, changed = s.items[target.Name]
			delete(s.items, target.Name)
			delete(s.budgets, target.Name)
		}
	}
	delete(s.instances, target)
	s.mu.Unlock()
	s.notify(changed)
	return changed
}

func (s *State) Snapshot() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	st := Status{Items: map[string]time.Time{}, Budgets: map[string]int{}}
	if live(s.arm, now) {
		st.Arm = s.arm
	}
	for origin, w := range s.open {
		if !live(w.until, now) {
			continue
		}
		sets := make([]string, 0, len(w.sets))
		for set := range w.sets {
			sets = append(sets, set)
		}
		sort.Strings(sets)
		if origin == "" {
			st.Open, st.OpenSets = w.until, sets
			continue
		}
		if st.RemoteOpen == nil {
			st.RemoteOpen = map[string]OpenStatus{}
		}
		st.RemoteOpen[origin] = OpenStatus{w.until, sets}
	}
	for name, exp := range s.items {
		if live(exp, now) {
			st.Items[name] = exp
			if n, ok := s.budgets[name]; ok {
				st.Budgets[name] = n
			}
		}
	}
	return st
}

// GrantOnce makes key usable once, for OnceTTL. Regranting resets the window.
func (s *State) GrantOnce(key string) {
	s.mu.Lock()
	s.once[key] = s.clock.Now().Add(OnceTTL)
	s.mu.Unlock()
}

// UseOnce consumes key. Under concurrent calls exactly one returns true.
func (s *State) UseOnce(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.once[key]
	if !ok {
		return false
	}
	delete(s.once, key)
	return live(exp, s.clock.Now())
}

// NextExpiry returns the earliest stored expiry (possibly already past, if not
// yet swept) so the daemon can arm a timer for it.
func (s *State) NextExpiry() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var min time.Time
	found := false
	consider := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if !found || t.Before(min) {
			min, found = t, true
		}
	}
	consider(s.arm)
	for _, w := range s.open {
		consider(w.until)
	}
	for _, t := range s.items {
		consider(t)
	}
	for _, t := range s.once {
		consider(t)
	}
	return min, found
}

// Sweep drops expired entries and calls onChange if a visible grant (arm,
// open, item) was dropped. Expired one-time grants are dropped silently since
// they do not appear in Snapshot.
func (s *State) Sweep() []Target {
	s.mu.Lock()
	now := s.clock.Now()
	var expired []Target
	changed := false
	if !s.arm.IsZero() && !live(s.arm, now) {
		s.arm, changed = time.Time{}, true
		s.armEpoch++
		expired = append(expired, Tier("arm"))
	}
	for origin, w := range s.open {
		if !live(w.until, now) {
			delete(s.open, origin)
			expired = append(expired, OpenTier(origin))
			changed = true
		}
	}
	for name, exp := range s.items {
		if !live(exp, now) {
			delete(s.items, name)
			delete(s.budgets, name)
			expired = append(expired, Item(name))
			changed = true
		}
	}
	for k, exp := range s.once {
		if !live(exp, now) {
			delete(s.once, k)
		}
	}
	for _, target := range expired {
		delete(s.instances, target)
	}
	s.mu.Unlock()
	s.notify(changed)
	return expired
}
