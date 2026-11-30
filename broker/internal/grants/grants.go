// Package grants holds what is unlocked right now and until when. It is pure
// in-memory state with an injectable clock. Every query compares the stored
// expiry against clock.Now(), so a late or missing timer never serves an
// expired grant; Sweep only tidies storage and notifies observers.
package grants

import (
	"fmt"
	"sort"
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
	Items    map[string]time.Duration
}

// Status is a point-in-time view. A zero time means locked.
type Status struct {
	Arm, Open time.Time
	OpenSets  []string
	Items     map[string]time.Time
	Budgets   map[string]int // remaining uses, budget-mode items only
}

type State struct {
	clock    Clock
	onChange func()

	mu        sync.Mutex
	arm       time.Time
	open      time.Time
	openSets  map[string]bool
	items     map[string]time.Time
	budgets   map[string]int
	once      map[string]time.Time
	serial    uint64
	instances map[Target]uint64
}

// New returns an empty State. onChange (may be nil) is called after visible
// state changes, never while the internal lock is held.
func New(clock Clock, onChange func()) *State {
	return &State{
		clock:     clock,
		onChange:  onChange,
		openSets:  map[string]bool{},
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

func live(exp, now time.Time) bool { return now.Before(exp) }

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
	for _, set := range u.OpenSets {
		if set != "shared" && set != "project" {
			return fmt.Errorf("unknown open set %q", set)
		}
	}
	if u.Open > 0 {
		if t, ok := tiers["open"]; !ok || u.Open > t.Max {
			return fmt.Errorf("open duration %s exceeds max %s", u.Open, tiers["open"].Max)
		}
		if len(u.OpenSets) == 0 {
			return fmt.Errorf("open requires at least one set")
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
		s.arm = now.Add(u.Arm)
		s.replace(Tier("arm"))
		changed = true
	}
	if u.Open > 0 {
		s.open = now.Add(u.Open)
		s.replace(Tier("open"))
		s.openSets = map[string]bool{}
		for _, set := range u.OpenSets {
			s.openSets[set] = true
		}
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

func (s *State) Armed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return live(s.arm, s.clock.Now())
}

func (s *State) OpenFor(set string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return live(s.open, s.clock.Now()) && s.openSets[set]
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
func Item(name string) Target { return Target{"item", name} }
func All() Target             { return Target{"all", ""} }

// LockTarget interprets the selectors used by the command line and page.
func LockTarget(name string) Target {
	switch name {
	case "", "all":
		return All()
	case "arm", "open":
		return Tier(name)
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
	expiry := s.items[target.Name]
	if target == Tier("arm") {
		expiry = s.arm
	} else if target == Tier("open") {
		expiry = s.open
	}
	return Lease{s.instances[target], expiry}
}

// Lock clears the explicitly selected grant and invalidates its instance.
func (s *State) Lock(target Target) bool {
	s.mu.Lock()
	changed := false
	switch target {
	case All():
		changed = !s.arm.IsZero() || !s.open.IsZero() || len(s.items) > 0 || len(s.once) > 0
		s.arm, s.open = time.Time{}, time.Time{}
		clear(s.openSets)
		clear(s.items)
		clear(s.budgets)
		clear(s.once)
		clear(s.instances)
	case Tier("arm"):
		changed = !s.arm.IsZero()
		s.arm = time.Time{}
	case Tier("open"):
		changed = !s.open.IsZero()
		s.open = time.Time{}
		clear(s.openSets)
	default:
		if target.Kind == "item" {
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
	if live(s.open, now) {
		st.Open = s.open
		for set := range s.openSets {
			st.OpenSets = append(st.OpenSets, set)
		}
		sort.Strings(st.OpenSets)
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
	consider(s.open)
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
		expired = append(expired, Tier("arm"))
	}
	if !s.open.IsZero() && !live(s.open, now) {
		s.open, changed = time.Time{}, true
		expired = append(expired, Tier("open"))
		s.openSets = map[string]bool{}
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
