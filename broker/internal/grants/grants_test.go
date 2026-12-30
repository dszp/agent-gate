package grants

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/config"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

var t0 = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

var tiers = map[string]config.Tier{
	"arm":  {Default: time.Hour, Max: 4 * time.Hour},
	"open": {Default: time.Hour, Max: 12 * time.Hour},
}

var items = map[string]config.Item{
	"a":   {Name: "a", Max: 2 * time.Hour},
	"b":   {Name: "b", Max: 2 * time.Hour},
	"bud": {Name: "bud", Mode: "budget", Uses: 2, Max: time.Hour},
	"pu":  {Name: "pu", Mode: "per-use", Max: time.Hour},
}

func newState() (*State, *fakeClock, *int32) {
	c := &fakeClock{t: t0}
	var n int32
	return New(c, func() { atomic.AddInt32(&n, 1) }), c, &n
}

func TestApplyRejectsOverMax(t *testing.T) {
	s, _, n := newState()
	if err := s.Apply(Unlock{Arm: time.Hour, Open: 13 * time.Hour, OpenSets: []string{"shared"}}, tiers, items); err == nil {
		t.Fatal("want error for open 13h")
	}
	if s.Armed() || s.OpenFor("", "shared") || *n != 0 {
		t.Fatal("state changed after rejected Apply")
	}
	if err := s.Apply(Unlock{Items: map[string]time.Duration{"a": time.Hour, "b": 3 * time.Hour}}, tiers, items); err == nil {
		t.Fatal("want error for item over max")
	}
	if s.ItemUnlocked("a") {
		t.Fatal("item a applied despite error in b")
	}
}

func TestApplyValidation(t *testing.T) {
	cases := map[string]Unlock{
		"unknown item":  {Items: map[string]time.Duration{"zzz": time.Hour}},
		"bad set":       {Open: time.Hour, OpenSets: []string{"global"}},
		"zero item dur": {Items: map[string]time.Duration{"a": 0}},
		"negative arm":  {Arm: -time.Second},
		"open no sets":  {Open: time.Hour},
	}
	for name, u := range cases {
		s, _, n := newState()
		if err := s.Apply(u, tiers, items); err == nil {
			t.Errorf("%s: want error", name)
		}
		if s.Armed() || *n != 0 {
			t.Errorf("%s: state changed", name)
		}
	}
	// valid arm alongside an invalid item: nothing applied
	s, _, _ := newState()
	if err := s.Apply(Unlock{Arm: time.Hour, Items: map[string]time.Duration{"zzz": time.Hour}}, tiers, items); err == nil || s.Armed() {
		t.Fatal("all-or-nothing violated")
	}
}

func TestZeroTierDoesNotChange(t *testing.T) {
	s, c, _ := newState()
	must(t, s.Apply(Unlock{Arm: time.Hour}, tiers, items))
	c.Advance(10 * time.Minute)
	must(t, s.Apply(Unlock{Open: time.Hour, OpenSets: []string{"shared"}}, tiers, items))
	if got := s.Snapshot().Arm; !got.Equal(t0.Add(time.Hour)) {
		t.Fatalf("arm expiry changed: %v", got)
	}
}

func TestExpiryBoundary(t *testing.T) {
	s, c, _ := newState()
	must(t, s.Apply(Unlock{Arm: time.Hour, Open: time.Hour, OpenSets: []string{"shared"}, Items: map[string]time.Duration{"a": time.Hour}}, tiers, items))
	c.Advance(time.Hour - time.Nanosecond)
	if !s.Armed() || !s.OpenFor("", "shared") || !s.ItemUnlocked("a") {
		t.Fatal("should be live 1ns before expiry")
	}
	c.Advance(time.Nanosecond)
	if s.Armed() || s.OpenFor("", "shared") || s.ItemUnlocked("a") {
		t.Fatal("should be locked at expiry")
	}
}

func TestOpenSets(t *testing.T) {
	s, _, _ := newState()
	must(t, s.Apply(Unlock{Open: time.Hour, OpenSets: []string{"project"}}, tiers, items))
	if !s.OpenFor("", "project") || s.OpenFor("", "shared") {
		t.Fatal("only project should be open")
	}
	must(t, s.Apply(Unlock{Open: time.Hour, OpenSets: []string{"shared"}}, tiers, items))
	if s.OpenFor("", "project") || !s.OpenFor("", "shared") {
		t.Fatal("reapply should replace sets")
	}
}

func TestItemsExpireIndependently(t *testing.T) {
	s, c, _ := newState()
	must(t, s.Apply(Unlock{Items: map[string]time.Duration{"a": time.Hour, "b": 2 * time.Hour}}, tiers, items))
	c.Advance(time.Hour)
	if s.ItemUnlocked("a") || !s.ItemUnlocked("b") {
		t.Fatal("a should be expired, b live")
	}
}

func TestLockAll(t *testing.T) {
	s, _, n := newState()
	must(t, s.Apply(Unlock{Arm: time.Hour, Open: time.Hour, OpenSets: []string{"shared"}, Items: map[string]time.Duration{"a": time.Hour, "bud": time.Hour}}, tiers, items))
	s.GrantOnce("k")
	before := atomic.LoadInt32(n)
	s.Lock(LockTarget(""))
	if s.Armed() || s.OpenFor("", "shared") || s.ItemUnlocked("a") || s.ItemUnlocked("bud") || s.BudgetLeft("bud") != 0 || s.UseOnce("k") {
		t.Fatal("not fully locked")
	}
	if atomic.LoadInt32(n) != before+1 {
		t.Fatal("Lock should fire onChange once")
	}
	s.Lock(LockTarget(""))
	if atomic.LoadInt32(n) != before+1 {
		t.Fatal("no-op Lock must not fire onChange")
	}
}

func TestLockSelective(t *testing.T) {
	s, _, _ := newState()
	must(t, s.Apply(Unlock{Arm: time.Hour, Open: time.Hour, OpenSets: []string{"shared"}, Items: map[string]time.Duration{"a": time.Hour, "b": time.Hour}}, tiers, items))
	s.Lock(LockTarget("arm"))
	if s.Armed() || !s.OpenFor("", "shared") || !s.ItemUnlocked("a") {
		t.Fatal("arm lock leaked")
	}
	s.Lock(LockTarget("a"))
	if s.ItemUnlocked("a") || !s.ItemUnlocked("b") {
		t.Fatal("item lock wrong")
	}
	s.Lock(LockTarget("open"))
	if s.OpenFor("", "shared") || len(s.Snapshot().OpenSets) != 0 {
		t.Fatal("open lock wrong")
	}
}

func TestReapplyExtends(t *testing.T) {
	s, c, _ := newState()
	must(t, s.Apply(Unlock{Arm: time.Hour}, tiers, items))
	c.Advance(50 * time.Minute)
	must(t, s.Apply(Unlock{Arm: time.Hour}, tiers, items))
	c.Advance(30 * time.Minute)
	if !s.Armed() {
		t.Fatal("re-arm should have extended expiry")
	}
	if got := s.Snapshot().Arm; !got.Equal(t0.Add(110 * time.Minute)) {
		t.Fatalf("expiry %v", got)
	}
	// re-apply may also shorten
	must(t, s.Apply(Unlock{Arm: time.Minute}, tiers, items))
	if got := s.Snapshot().Arm; !got.Equal(c.Now().Add(time.Minute)) {
		t.Fatalf("reapply should replace: %v", got)
	}
}

func TestOnceConsumed(t *testing.T) {
	s, _, _ := newState()
	if s.UseOnce("k") {
		t.Fatal("ungranted key used")
	}
	s.GrantOnce("k")
	if !s.UseOnce("k") || s.UseOnce("k") {
		t.Fatal("want true then false")
	}
}

func TestOnceExpires(t *testing.T) {
	s, c, _ := newState()
	s.GrantOnce("k")
	s.GrantOnce("j")
	c.Advance(10*time.Minute - time.Nanosecond)
	if !s.UseOnce("j") {
		t.Fatal("j should be live 1ns before expiry")
	}
	c.Advance(time.Nanosecond)
	if s.UseOnce("k") {
		t.Fatal("k should be expired at 10m")
	}
}

func TestUseOnceRace(t *testing.T) {
	for i := 0; i < 200; i++ {
		s, _, _ := newState()
		s.GrantOnce("k")
		var wins int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if s.UseOnce("k") {
					atomic.AddInt32(&wins, 1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if wins != 1 {
			t.Fatalf("iteration %d: %d winners", i, wins)
		}
	}
}

func TestBudget(t *testing.T) {
	s, _, n := newState()
	must(t, s.Apply(Unlock{Items: map[string]time.Duration{"bud": time.Hour, "a": time.Hour}}, tiers, items))
	if s.BudgetLeft("bud") != 2 {
		t.Fatalf("budget %d", s.BudgetLeft("bud"))
	}
	if got := s.Snapshot().Budgets; len(got) != 1 || got["bud"] != 2 {
		t.Fatalf("snapshot budgets %v", got)
	}
	if !s.UseBudget("bud") || s.BudgetLeft("bud") != 1 || !s.ItemUnlocked("bud") {
		t.Fatal("first use")
	}
	before := atomic.LoadInt32(n)
	if !s.UseBudget("bud") {
		t.Fatal("second use")
	}
	if s.ItemUnlocked("bud") || s.BudgetLeft("bud") != 0 || atomic.LoadInt32(n) != before+1 {
		t.Fatal("exhausted budget must lock the item and fire onChange")
	}
	if s.UseBudget("bud") || s.UseBudget("a") || s.UseBudget("nope") {
		t.Fatal("use must fail when exhausted, non-budget, or unknown")
	}
}

func TestUseBudgetNeedsUnlocked(t *testing.T) {
	s, c, _ := newState()
	s.SetBudget("bud", 3) // not unlocked yet
	if s.UseBudget("bud") {
		t.Fatal("locked item consumed budget")
	}
	must(t, s.Apply(Unlock{Items: map[string]time.Duration{"bud": time.Hour}}, tiers, items))
	c.Advance(time.Hour)
	if s.UseBudget("bud") || s.BudgetLeft("bud") != 0 {
		t.Fatal("expired item consumed budget")
	}
	// reapply resets budget to Uses
	must(t, s.Apply(Unlock{Items: map[string]time.Duration{"bud": time.Hour}}, tiers, items))
	if s.BudgetLeft("bud") != 2 {
		t.Fatalf("budget %d", s.BudgetLeft("bud"))
	}
}

func TestSweepAndNextExpiry(t *testing.T) {
	s, c, n := newState()
	if _, ok := s.NextExpiry(); ok {
		t.Fatal("empty state has no expiry")
	}
	must(t, s.Apply(Unlock{Arm: time.Hour, Items: map[string]time.Duration{"a": 30 * time.Minute}}, tiers, items))
	s.GrantOnce("k")
	if got, ok := s.NextExpiry(); !ok || !got.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("next %v %v", got, ok)
	}
	before := atomic.LoadInt32(n)
	s.Sweep()
	if atomic.LoadInt32(n) != before {
		t.Fatal("sweep with nothing expired must not fire onChange")
	}
	c.Advance(30 * time.Minute)
	s.Sweep()
	if atomic.LoadInt32(n) != before+1 {
		t.Fatal("sweep of expired item must fire onChange once")
	}
	if got, _ := s.NextExpiry(); !got.Equal(t0.Add(time.Hour)) {
		t.Fatalf("next after sweep %v", got)
	}
	c.Advance(time.Hour)
	s.Sweep()
	if _, ok := s.NextExpiry(); ok {
		t.Fatal("everything swept")
	}
}

func TestOnChangeCanCallSnapshot(t *testing.T) {
	c := &fakeClock{t: t0}
	var s *State
	calls := 0
	s = New(c, func() { calls++; _ = s.Snapshot(); _ = s.Armed() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Apply(Unlock{Arm: time.Hour, Items: map[string]time.Duration{"bud": time.Hour}}, tiers, items)
		s.UseBudget("bud")
		s.UseBudget("bud")
		s.Lock(LockTarget("arm"))
		c.Advance(2 * time.Hour)
		s.Sweep()
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock: onChange re-entered State")
	}
	if calls == 0 {
		t.Fatal("onChange never called")
	}
}

func TestSnapshotZeroWhenLocked(t *testing.T) {
	s, c, _ := newState()
	must(t, s.Apply(Unlock{Arm: time.Minute, Items: map[string]time.Duration{"a": time.Minute}}, tiers, items))
	c.Advance(time.Minute)
	st := s.Snapshot()
	if !st.Arm.IsZero() || !st.Open.IsZero() || len(st.Items) != 0 || len(st.OpenSets) != 0 {
		t.Fatalf("expired state leaked into snapshot: %+v", st)
	}
}

func TestNilOnChange(t *testing.T) {
	s := New(&fakeClock{t: t0}, nil)
	must(t, s.Apply(Unlock{Arm: time.Hour}, tiers, items))
	s.Lock(LockTarget(""))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestApplyRejectsPerUseItem(t *testing.T) {
	s, _, n := newState()
	err := s.Apply(Unlock{Arm: time.Hour, Items: map[string]time.Duration{"a": time.Hour, "pu": time.Hour}}, tiers, items)
	if err == nil {
		t.Fatal("want error for per-use item")
	}
	if s.Armed() || s.ItemUnlocked("a") || s.ItemUnlocked("pu") || *n != 0 {
		t.Fatal("state changed after rejected Apply")
	}
	s.GrantOnce("once:r1")
	if !s.UseOnce("once:r1") {
		t.Fatal("per-use path is GrantOnce/UseOnce")
	}
}

func TestTypedLocksDoNotConfuseItemAndTier(t *testing.T) {
	s, _, _ := newState()
	items := map[string]config.Item{"arm": {Name: "arm", Mode: "window", Max: time.Hour}}
	if err := s.Apply(Unlock{Arm: time.Hour, Items: map[string]time.Duration{"arm": time.Hour}}, tiers, items); err != nil {
		t.Fatal(err)
	}
	s.Lock(Item("arm"))
	if !s.Armed() || s.ItemUnlocked("arm") {
		t.Fatal("item lock affected the arm tier")
	}
}

// Each origin's open window is its own grant: a window for this host never
// serves a remote machine, and one remote's window serves neither this host
// nor another remote.
func TestOpenPerOrigin(t *testing.T) {
	s, c, _ := newState()
	must(t, s.Apply(Unlock{Open: time.Hour, OpenSets: []string{"shared"}}, tiers, items))
	if !s.OpenFor("", "shared") || s.OpenFor("mac-dev", "shared") {
		t.Fatal("local window served a remote origin")
	}
	must(t, s.Apply(Unlock{RemoteOpen: map[string]OpenSel{"mac-dev": {Duration: 3 * time.Hour, Sets: []string{"project"}}}}, tiers, items))
	if s.OpenFor("", "project") || !s.OpenFor("mac-dev", "project") || s.OpenFor("mac-dev", "shared") || s.OpenFor("other", "project") {
		t.Fatal("remote window leaked across origins")
	}
	if !s.OpenFor("", "shared") {
		t.Fatal("remote unlock changed the local window")
	}
	local, remote := s.Lease(OpenTier("")), s.Lease(OpenTier("mac-dev"))
	if !local.Expiry.Equal(t0.Add(time.Hour)) || !remote.Expiry.Equal(t0.Add(3*time.Hour)) || local.ID == remote.ID {
		t.Fatalf("leases not independent: local %+v remote %+v", local, remote)
	}
	if OpenTier("") != Tier("open") {
		t.Fatal("this host's open target changed")
	}
	st := s.Snapshot()
	if got := st.RemoteOpen["mac-dev"]; !got.Until.Equal(t0.Add(3*time.Hour)) || len(got.Sets) != 1 || got.Sets[0] != "project" {
		t.Fatalf("snapshot remote = %+v", st.RemoteOpen)
	}
	if mine := st.For("mac-dev"); !mine.Open.Equal(t0.Add(3*time.Hour)) || len(mine.OpenSets) != 1 || mine.OpenSets[0] != "project" || mine.RemoteOpen != nil {
		t.Fatalf("remote view = %+v", mine)
	}
	if mine := st.For(""); !mine.Open.Equal(t0.Add(time.Hour)) || mine.RemoteOpen != nil {
		t.Fatalf("local view = %+v", mine)
	}
	c.Advance(time.Hour)
	if s.OpenFor("", "shared") || !s.OpenFor("mac-dev", "project") {
		t.Fatal("expiries not independent")
	}
	if exp := s.Sweep(); len(exp) != 1 || exp[0] != OpenTier("") {
		t.Fatalf("sweep = %+v", exp)
	}
	if next, ok := s.NextExpiry(); !ok || !next.Equal(t0.Add(3*time.Hour)) {
		t.Fatalf("next expiry = %v %v", next, ok)
	}
	c.Advance(2 * time.Hour)
	if exp := s.Sweep(); len(exp) != 1 || exp[0] != OpenTier("mac-dev") {
		t.Fatalf("sweep = %+v", exp)
	}
	if len(s.Snapshot().RemoteOpen) != 0 {
		t.Fatal("expired remote window still listed")
	}
}

func TestRemoteOpenValidation(t *testing.T) {
	s, _, n := newState()
	for name, u := range map[string]Unlock{
		"over max":   {RemoteOpen: map[string]OpenSel{"mac-dev": {Duration: 13 * time.Hour, Sets: []string{"shared"}}}},
		"no sets":    {RemoteOpen: map[string]OpenSel{"mac-dev": {Duration: time.Hour}}},
		"sensitive":  {RemoteOpen: map[string]OpenSel{"mac-dev": {Duration: time.Hour, Sets: []string{"sensitive"}}}},
		"zero":       {RemoteOpen: map[string]OpenSel{"mac-dev": {Sets: []string{"shared"}}}},
		"empty name": {RemoteOpen: map[string]OpenSel{"": {Duration: time.Hour, Sets: []string{"shared"}}}},
		"with bad local": {Open: 13 * time.Hour, OpenSets: []string{"shared"},
			RemoteOpen: map[string]OpenSel{"mac-dev": {Duration: time.Hour, Sets: []string{"shared"}}}},
	} {
		if err := s.Apply(u, tiers, items); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if s.OpenFor("mac-dev", "shared") || *n != 0 {
		t.Fatal("state changed after rejected Apply")
	}
}

func TestLockClearsRemoteOpen(t *testing.T) {
	s, _, _ := newState()
	remote := map[string]OpenSel{"mac-dev": {Duration: time.Hour, Sets: []string{"shared"}}, "mac-two": {Duration: time.Hour, Sets: []string{"shared"}}}
	must(t, s.Apply(Unlock{Open: time.Hour, OpenSets: []string{"shared"}, RemoteOpen: remote}, tiers, items))
	before := s.Lease(OpenTier("mac-two"))
	if !s.Lock(OpenTier("mac-dev")) || s.OpenFor("mac-dev", "shared") || !s.OpenFor("mac-two", "shared") || !s.OpenFor("", "shared") {
		t.Fatal("locking one remote window touched another origin")
	}
	if s.Lease(OpenTier("mac-two")) != before {
		t.Fatal("locking one remote window replaced another's lease")
	}
	if !s.Lock(Tier("open")) || s.OpenFor("", "shared") || !s.OpenFor("mac-two", "shared") {
		t.Fatal("locking this host's window touched a remote window")
	}
	must(t, s.Apply(Unlock{RemoteOpen: remote}, tiers, items))
	if !s.Lock(All()) || s.OpenFor("mac-dev", "shared") || s.OpenFor("mac-two", "shared") || len(s.Snapshot().RemoteOpen) != 0 {
		t.Fatal("lock all left a remote window")
	}
	if (s.Lease(OpenTier("mac-dev")) != Lease{}) {
		t.Fatal("lock all left a remote lease")
	}
}

func epochs(s *State) (live bool, arm, all uint64) {
	until, a, l := s.ArmState()
	return !until.IsZero(), a, l
}

func TestArmEpoch(t *testing.T) {
	arm := func(s *State) {
		t.Helper()
		if err := s.Apply(Unlock{Arm: time.Hour}, tiers, items); err != nil {
			t.Fatal(err)
		}
	}
	// Epochs start at a random value per boot, so each check is relative
	// to the state's first reading.
	bases := map[*State][2]uint64{}
	fresh := func() (*State, *fakeClock) {
		s, c, _ := newState()
		_, a, al := epochs(s)
		bases[s] = [2]uint64{a, al}
		return s, c
	}
	want := func(s *State, step string, live bool, wantArm, wantAll uint64) {
		t.Helper()
		l, a, al := epochs(s)
		a, al = a-bases[s][0], al-bases[s][1]
		if l != live || a != wantArm || al != wantAll {
			t.Fatalf("%s: live=%v armEpoch=+%d allEpoch=+%d; want live=%v armEpoch=+%d allEpoch=+%d", step, l, a, al, live, wantArm, wantAll)
		}
	}

	t.Run("never armed", func(t *testing.T) {
		s, _ := fresh()
		want(s, "fresh", false, 0, 0)
		s.Lock(Tier("arm"))
		want(s, "lock with no arm", false, 0, 0)
	})
	t.Run("re-arm while armed keeps the epoch", func(t *testing.T) {
		s, c := fresh()
		arm(s)
		want(s, "first arm", true, 0, 0)
		c.Advance(10 * time.Minute)
		arm(s)
		want(s, "re-arm", true, 0, 0)
		until, _, _ := s.ArmState()
		if !until.Equal(c.Now().Add(time.Hour)) {
			t.Fatalf("until = %v, want the extended end", until)
		}
	})
	t.Run("lock then re-arm bumps", func(t *testing.T) {
		s, _ := fresh()
		arm(s)
		s.Lock(Tier("arm"))
		want(s, "after lock", false, 1, 0)
		s.Lock(Tier("arm"))
		want(s, "second lock of a cleared arm", false, 1, 0)
		arm(s)
		want(s, "re-arm", true, 1, 0)
	})
	t.Run("expiry plus sweep bumps once", func(t *testing.T) {
		s, c := fresh()
		arm(s)
		c.Advance(2 * time.Hour)
		want(s, "lapsed, unswept", false, 1, 0) // the value Sweep will give
		s.Sweep()
		want(s, "swept", false, 1, 0)
		s.Sweep()
		arm(s)
		want(s, "re-arm after sweep", true, 1, 0)
	})
	t.Run("apply after a lapsed unswept arm bumps", func(t *testing.T) {
		s, c := fresh()
		arm(s)
		c.Advance(2 * time.Hour)
		arm(s)
		want(s, "re-arm over lapsed arm", true, 1, 0)
		s.Sweep() // the new arm is live: nothing to sweep
		want(s, "sweep of a live arm", true, 1, 0)
	})
	t.Run("apply without arm leaves epochs", func(t *testing.T) {
		s, c := fresh()
		arm(s)
		c.Advance(2 * time.Hour)
		if err := s.Apply(Unlock{Items: map[string]time.Duration{"a": time.Hour}}, tiers, items); err != nil {
			t.Fatal(err)
		}
		want(s, "item unlock over lapsed arm", false, 1, 0)
	})
	t.Run("lock all bumps both", func(t *testing.T) {
		s, _ := fresh()
		arm(s)
		s.Lock(All())
		want(s, "lock all while armed", false, 1, 1)
		s.Lock(All())
		want(s, "lock all again, arm already clear", false, 1, 2)
	})
	t.Run("lock all bumps allEpoch with no arm", func(t *testing.T) {
		s, _ := fresh()
		s.Lock(All())
		want(s, "lock all, never armed", false, 0, 1)
	})
	t.Run("other locks leave epochs", func(t *testing.T) {
		s, _ := fresh()
		arm(s)
		if err := s.Apply(Unlock{Open: time.Hour, OpenSets: []string{"shared"}, Items: map[string]time.Duration{"a": time.Hour}}, tiers, items); err != nil {
			t.Fatal(err)
		}
		s.Lock(Tier("open"))
		s.Lock(Item("a"))
		want(s, "open and item locks", true, 0, 0)
	})
}

// Records minted before a restart must never match the epochs of a new boot:
// each State starts its epochs at a random value.
func TestEpochsSeededPerBoot(t *testing.T) {
	a, _, _ := newState()
	b, _, _ := newState()
	_, aArm, aAll := epochs(a)
	_, bArm, bAll := epochs(b)
	if aArm == bArm || aAll == bAll {
		t.Fatalf("two boots share epochs: arm %d/%d all %d/%d", aArm, bArm, aAll, bAll)
	}
}

// A lapsed arm that no sweep has seen already reports the epoch the sweep,
// a lock or a re-arm will produce, so equality alone decides validity.
func TestLapsedArmReportsNextEpoch(t *testing.T) {
	for _, end := range []struct {
		name string
		do   func(s *State)
	}{
		{"sweep", func(s *State) { s.Sweep() }},
		{"lock arm", func(s *State) { s.Lock(Tier("arm")) }},
		{"lock all", func(s *State) { s.Lock(All()) }},
		{"re-arm", func(s *State) { _ = s.Apply(Unlock{Arm: time.Hour}, tiers, items) }},
	} {
		t.Run(end.name, func(t *testing.T) {
			s, c, _ := newState()
			if err := s.Apply(Unlock{Arm: time.Hour}, tiers, items); err != nil {
				t.Fatal(err)
			}
			_, live, _ := s.ArmState()
			c.Advance(2 * time.Hour)
			_, lapsed, _ := s.ArmState()
			if lapsed != live+1 {
				t.Fatalf("lapsed arm epoch %d, want %d", lapsed, live+1)
			}
			end.do(s)
			if _, after, _ := s.ArmState(); after != lapsed {
				t.Fatalf("after %s: epoch %d, want %d", end.name, after, lapsed)
			}
		})
	}
}

func TestLockTargetCF(t *testing.T) {
	if got := LockTarget("cf"); got != (Target{Kind: "cf"}) {
		t.Fatalf("LockTarget(cf) = %+v", got)
	}
	s, _, _ := newState()
	if s.Lock(LockTarget("cf")) {
		t.Fatal("a cf target changed the grants")
	}
}

func TestLockTargetGH(t *testing.T) {
	if got := LockTarget("gh"); got != (Target{Kind: "gh"}) {
		t.Fatalf("LockTarget(gh) = %+v", got)
	}
	s, _, _ := newState()
	if s.Lock(LockTarget("gh")) {
		t.Fatal("a gh target changed the grants")
	}
}
