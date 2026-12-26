package grants

import (
	"testing"
	"time"
	"unsafe"
)

// resumed returns a time whose wall reading is wall's and whose monotonic
// reading is mono's: what time.Now returns after a suspend, when the wall
// clock moved on and Linux's monotonic clock did not. Both must carry a
// monotonic reading. It relies on time.Time's layout (wall, ext, loc), where
// ext holds the monotonic reading; resumedOK checks that it worked.
func resumed(wall, mono time.Time) time.Time {
	type layout struct {
		wall uint64
		ext  int64
		loc  *time.Location
	}
	w, m := *(*layout)(unsafe.Pointer(&wall)), *(*layout)(unsafe.Pointer(&mono))
	w.ext = m.ext
	return *(*time.Time)(unsafe.Pointer(&w))
}

// A grant ends at the wall time the owner was shown, even when the machine
// was suspended (or its VM paused) and the monotonic clock fell behind.
func TestGrantEndsAtWallTimeAfterSuspend(t *testing.T) {
	start := time.Now()
	exp := start.Add(20 * time.Minute)
	now := resumed(start.Add(time.Hour), start.Add(time.Minute))
	if now.Sub(exp) >= 0 || now.Round(0).Sub(exp.Round(0)) <= 0 {
		t.Skip("cannot build a time with a lagging monotonic reading on this Go version")
	}
	if Live(exp, now) {
		t.Fatal("a grant 40 minutes past its end by the wall clock is still live")
	}
	// Either reading ends it: a wall clock stepped back does not extend it.
	if Live(exp, resumed(start.Add(time.Minute), start.Add(time.Hour))) {
		t.Fatal("a grant past its end by the monotonic clock is still live")
	}
	if !Live(exp, start.Add(time.Minute)) {
		t.Fatal("a grant inside its window is not live")
	}

	c := &fakeClock{t: start}
	s := New(c, nil)
	if err := s.Apply(Unlock{Arm: 20 * time.Minute, Items: map[string]time.Duration{"a": 20 * time.Minute}}, tiers, items); err != nil {
		t.Fatal(err)
	}
	s.GrantOnce("k")
	c.mu.Lock()
	c.t = now
	c.mu.Unlock()
	if s.Armed() || s.ItemUnlocked("a") || s.UseOnce("k") {
		t.Fatalf("after a suspend past the end: armed %v, item %v", s.Armed(), s.ItemUnlocked("a"))
	}
}
