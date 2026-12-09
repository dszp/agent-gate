package cfmint_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// useMintedIP sets the minter's minted_ip the way the config parser does.
func (r *rig) useMintedIP(cidrs []string, egress bool) {
	m := r.cfg.Minters["main"]
	m.MintedIP, m.MintedEgress = cidrs, egress
	r.cfg.Minters["main"] = m
}

func (r *rig) setEgress(ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.egressIP, r.egressErr = ip, nil
}

func (r *rig) probes() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.egressCalls
}

// advance moves the manager's clock forward by d.
func (r *rig) advance(d time.Duration) {
	base := r.now()
	r.now = func() time.Time { return base.Add(d) }
}

func ipsOf(r *rig) [][]string {
	var out [][]string
	for _, t := range r.fake.Live() {
		out = append(out, t.IPIn)
	}
	return out
}

func TestMintedIPCIDRs(t *testing.T) {
	r := newRig(t, allGroups...)
	cidrs := []string{"192.0.2.0/24", "2001:db8::/32"}
	r.useMintedIP(cidrs, false)
	r.armed()
	ctx := context.Background()
	if _, err := r.m.Daily(ctx, r.approval("/home/x/proj", "", workerScope)); err != nil {
		t.Fatal(err)
	}
	r.change("req-1", "/home/x/proj", time.Hour)
	if _, err := r.m.Change(ctx, "req-1", "/home/x/proj"); err != nil {
		t.Fatal(err)
	}
	// A remote caller's tokens carry configured CIDRs too.
	remote := r.approval("remote:mac-dev:proj", "mac-dev", workerScope)
	if _, err := r.m.Daily(ctx, remote); err != nil {
		t.Fatal(err)
	}
	live := r.fake.Live()
	if len(live) != 3 {
		t.Fatalf("%d live tokens", len(live))
	}
	for _, tk := range live {
		if !slices.Equal(tk.IPIn, cidrs) {
			t.Errorf("%s: IPIn = %v, want %v", tk.Name, tk.IPIn, cidrs)
		}
	}
	if r.probes() != 0 {
		t.Fatal("CIDRs alone caused an egress probe")
	}
	for _, rec := range r.records() {
		if rec.IP != "" {
			t.Errorf("%s: IP %q recorded for a CIDR filter", rec.ID, rec.IP)
		}
	}
}

func TestEgressFilterLocalOnly(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.setEgress("203.0.113.9")
	r.armed()
	ctx := context.Background()
	local, err := r.m.Daily(ctx, r.approval("/home/x/proj", "", workerScope))
	if err != nil {
		t.Fatal(err)
	}
	if got := ipsOf(r); len(got) != 1 || !slices.Equal(got[0], []string{"203.0.113.9/32"}) {
		t.Fatalf("local token filter = %v", got)
	}
	for _, rec := range r.records() {
		if rec.ID == local.RecordID && rec.IP != "203.0.113.9" {
			t.Fatalf("record IP = %q", rec.IP)
		}
	}
	probes := r.probes()
	rem, err := r.m.Daily(ctx, r.approval("remote:mac-dev:proj", "mac-dev", workerScope))
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range r.fake.Live() {
		if tk.ID == rem.RecordID && len(tk.IPIn) != 0 {
			t.Fatalf("remote token has filter %v", tk.IPIn)
		}
	}
	for _, rec := range r.records() {
		if rec.ID == rem.RecordID && rec.IP != "" {
			t.Fatalf("remote record IP = %q", rec.IP)
		}
	}
	if r.probes() != probes {
		t.Fatal("a remote caller's mint probed this host's egress")
	}
	// Remote change tokens too.
	r.change("req-r", "remote:mac-dev:proj", time.Hour)
	_ = r.st.UpdateCF(func(s *store.CFState) error {
		for i := range s.Changes {
			if s.Changes[i].ID == "req-r" {
				s.Changes[i].Origin = "mac-dev"
			}
		}
		return nil
	})
	cs, err := r.m.Change(ctx, "req-r", "remote:mac-dev:proj")
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range r.fake.Live() {
		if tk.ID == cs.RecordID && len(tk.IPIn) != 0 {
			t.Fatalf("remote change token has filter %v", tk.IPIn)
		}
	}
}

func TestEgressChangeRemints(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.setEgress("203.0.113.9")
	r.armed()
	ctx := context.Background()
	a := r.approval("/home/x/proj", "", workerScope)
	first, err := r.m.Daily(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	// The address changes; within five minutes the cached one is trusted.
	r.setEgress("203.0.113.77")
	r.advance(4*time.Minute + 59*time.Second)
	again, err := r.m.Daily(ctx, a)
	if err != nil || again.RecordID != first.RecordID || again.Token != first.Token {
		t.Fatalf("within the cache: %+v %v", again, err)
	}
	if r.probes() != 1 || r.posts() != 1 {
		t.Fatalf("within the cache: %d probes, %d mints", r.probes(), r.posts())
	}
	if !r.m.Current(first.RecordID) {
		t.Fatal("the token is not current within the cache window")
	}
	// Past five minutes the next serve probes, deletes and mints anew.
	r.advance(5 * time.Minute)
	next, err := r.m.Daily(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if next.RecordID == first.RecordID || next.Token == first.Token {
		t.Fatal("the old token was served after the address changed")
	}
	if r.probes() != 2 || r.posts() != 2 {
		t.Fatalf("%d probes, %d mints", r.probes(), r.posts())
	}
	r.wantGone(first.RecordID)
	if got := ipsOf(r); len(got) != 1 || !slices.Equal(got[0], []string{"203.0.113.77/32"}) {
		t.Fatalf("live filters = %v", got)
	}
	recs := r.records()
	if len(recs) != 1 || recs[0].ID != next.RecordID || recs[0].IP != "203.0.113.77" {
		t.Fatalf("records = %+v", recs)
	}
	if r.m.Current(first.RecordID) || !r.m.Current(next.RecordID) {
		t.Fatal("Current disagrees with the swap")
	}
	if len(r.eventsOf("cf-delete")) != 1 {
		t.Fatalf("cf-delete events: %v", r.eventsOf("cf-delete"))
	}
}

// The old token must not stay servable when its delete fails.
func TestEgressChangeDeleteFailsStillSwaps(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.setEgress("203.0.113.9")
	r.armed()
	ctx := context.Background()
	a := r.approval("/home/x/proj", "", workerScope)
	first, err := r.m.Daily(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	r.setEgress("203.0.113.77")
	r.advance(5 * time.Minute)
	r.fake.FailNextMethod("DELETE", 1, 500)
	next, err := r.m.Daily(ctx, a)
	if err != nil || next.RecordID == first.RecordID {
		t.Fatalf("%+v %v", next, err)
	}
	if r.m.Current(first.RecordID) {
		t.Fatal("the old token is still current after its delete failed")
	}
	var deleting int
	for _, rec := range r.records() {
		if rec.ID == first.RecordID && rec.Deleting {
			deleting++
		}
	}
	if deleting != 1 {
		t.Fatalf("old record not kept as Deleting: %+v", r.records())
	}
	// The pass retries it, as for any failed delete.
	r.advance(5*time.Minute + cfmint.RetryEvery + time.Second)
	r.m.Reconcile(ctx)
	r.wantGone(first.RecordID)
}

func TestEgressProbeFailsClosed(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.armed()
	ctx := context.Background()
	r.mu.Lock()
	r.egressErr = errors.New("trace endpoint unreachable")
	r.mu.Unlock()
	const prefix = "cannot learn this host's public IP: "

	// Daily mint.
	a := r.approval("/home/x/proj", "", workerScope)
	s, err := r.m.Daily(ctx, a)
	wantMintErr(t, err, "mint_failed", prefix+"trace endpoint unreachable")
	if s.Token != "" || r.posts() != 0 {
		t.Fatalf("daily: token %q, %d POSTs reached the fake", s.Token, r.posts())
	}
	// Change mint.
	r.change("req-1", "/home/x/proj", time.Hour)
	cs, err := r.m.Change(ctx, "req-1", "/home/x/proj")
	wantMintErr(t, err, "mint_failed", prefix+"trace endpoint unreachable")
	if cs.Token != "" || r.posts() != 0 {
		t.Fatalf("change: token %q, %d POSTs reached the fake", cs.Token, r.posts())
	}
	// A failed probe is not cached: the next serve probes again and works.
	r.setEgress("203.0.113.9")
	if _, err := r.m.Daily(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := ipsOf(r); len(got) != 1 || !slices.Equal(got[0], []string{"203.0.113.9/32"}) {
		t.Fatalf("filters = %v", got)
	}

	// An existing egress token is not served once its address cannot be
	// checked, and nothing is minted in its place.
	r.advance(6 * time.Minute)
	r.mu.Lock()
	r.egressErr = errors.New("trace endpoint unreachable")
	r.mu.Unlock()
	posts := r.posts()
	s, err = r.m.Daily(ctx, a)
	wantMintErr(t, err, "mint_failed", prefix+"trace endpoint unreachable")
	if s.Token != "" || r.posts() != posts {
		t.Fatalf("reuse: token %q, %d new POSTs", s.Token, r.posts()-posts)
	}
}

func TestEgressNilProbeFailsClosed(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.armed()
	m := cfmint.New(cfmint.Deps{API: r.api, Store: r.st,
		Sealed: func(string) ([]byte, error) { return []byte(r.token), nil },
		Config: func() *config.Cloudflare { return r.cfg }, Arm: func() cfmint.ArmState { return r.arm },
		Log: func(audit.Event) {}})
	_, err := m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	wantMintErr(t, err, "mint_failed", "cannot learn this host's public IP: ")
	if r.posts() != 0 {
		t.Fatal("minted without a probe")
	}
}

// A change token is minted once (F16): when this host's address moves, the
// token is deleted and the change is not minted again.
func TestEgressChangeTokenNotReminted(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.setEgress("203.0.113.9")
	ctx := context.Background()
	r.change("req-1", "/home/x/proj", 2*time.Hour)
	first, err := r.m.Change(ctx, "req-1", "/home/x/proj")
	if err != nil {
		t.Fatal(err)
	}
	if got := ipsOf(r); len(got) != 1 || !slices.Equal(got[0], []string{"203.0.113.9/32"}) {
		t.Fatalf("filters = %v", got)
	}
	r.setEgress("203.0.113.77")
	r.advance(5 * time.Minute)
	s, err := r.m.Change(ctx, "req-1", "/home/x/proj")
	wantMintErr(t, err, "mint_failed", "this host's public IP changed; request a new change")
	if s.Token != "" {
		t.Fatal("a token was served after the address changed")
	}
	r.wantGone(first.RecordID)
	if r.posts() != 1 {
		t.Fatalf("%d mints: the change was minted again", r.posts())
	}
	if r.m.ChangeCurrent(first.RecordID) {
		t.Fatal("the deleted change token is current")
	}
	// It stays that way, and the page has the reason.
	_, err = r.m.Change(ctx, "req-1", "/home/x/proj")
	wantMintErr(t, err, "mint_failed", "request a new change")
	if err := r.m.MintChange(ctx, "req-1"); err == nil {
		t.Fatal("MintChange minted the change again")
	}
	if r.posts() != 1 {
		t.Fatalf("%d mints", r.posts())
	}
	if got := r.changeRecord("req-1").MintError; got != "mint_failed: this host's public IP changed; request a new change" {
		t.Fatalf("MintError = %q", got)
	}
}

func TestEgressChangeTokenSameIPServed(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.setEgress("203.0.113.9")
	ctx := context.Background()
	r.change("req-1", "/home/x/proj", 2*time.Hour)
	first, err := r.m.Change(ctx, "req-1", "/home/x/proj")
	if err != nil {
		t.Fatal(err)
	}
	r.advance(10 * time.Minute)
	again, err := r.m.Change(ctx, "req-1", "/home/x/proj")
	if err != nil || again.Token != first.Token || r.posts() != 1 || r.probes() != 2 {
		t.Fatalf("%+v %v; %d mints, %d probes", again, err, r.posts(), r.probes())
	}
}

func TestEgressIPv6Filter(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.setEgress("2001:db8::5")
	r.armed()
	if _, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope)); err != nil {
		t.Fatal(err)
	}
	if got := ipsOf(r); len(got) != 1 || !slices.Equal(got[0], []string{"2001:db8::5/128"}) {
		t.Fatalf("filters = %v", got)
	}
}

const reloadChanged = "this minter's IP filter changed; request a new change"

func TestReloadTightenedFilterRemintsDaily(t *testing.T) {
	for name, tc := range map[string]struct {
		cidrs  []string
		egress bool
		want   []string
	}{
		"none to cidrs":  {[]string{"192.0.2.0/24"}, false, []string{"192.0.2.0/24"}},
		"none to egress": {nil, true, []string{"203.0.113.9/32"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, allGroups...)
			r.setEgress("203.0.113.9")
			r.armed()
			ctx := context.Background()
			a := r.approval("/home/x/proj", "", workerScope)
			first, err := r.m.Daily(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			if got := ipsOf(r); len(got) != 1 || len(got[0]) != 0 {
				t.Fatalf("test setup: first token filtered %v", got)
			}
			r.useMintedIP(tc.cidrs, tc.egress)
			next, err := r.m.Daily(ctx, a)
			if err != nil || next.RecordID == first.RecordID || next.Token == first.Token {
				t.Fatalf("%+v %v: the unfiltered token was served after the reload", next, err)
			}
			r.wantGone(first.RecordID)
			if got := ipsOf(r); len(got) != 1 || !slices.Equal(got[0], tc.want) {
				t.Fatalf("new token filter = %v, want %v", got, tc.want)
			}
			if r.posts() != 2 {
				t.Fatalf("%d mints", r.posts())
			}
		})
	}
}

func TestReloadTightenedFilterEndsChange(t *testing.T) {
	r := newRig(t, allGroups...)
	ctx := context.Background()
	r.change("req-1", "/home/x/proj", 2*time.Hour)
	first, err := r.m.Change(ctx, "req-1", "/home/x/proj")
	if err != nil {
		t.Fatal(err)
	}
	r.useMintedIP([]string{"192.0.2.0/24"}, false)
	s, err := r.m.Change(ctx, "req-1", "/home/x/proj")
	wantMintErr(t, err, "mint_failed", reloadChanged)
	if s.Token != "" {
		t.Fatal("the unfiltered change token was served after the reload")
	}
	r.wantGone(first.RecordID)
	if r.posts() != 1 {
		t.Fatalf("%d mints: the change was minted again", r.posts())
	}
	_, err = r.m.Change(ctx, "req-1", "/home/x/proj")
	wantMintErr(t, err, "mint_failed", reloadChanged)
	if got := r.changeRecord("req-1").MintError; got != "mint_failed: "+reloadChanged {
		t.Fatalf("MintError = %q", got)
	}
}

func TestReloadCIDRChangeDetected(t *testing.T) {
	a1, a2 := []string{"192.0.2.0/24"}, []string{"198.51.100.0/24"}
	t.Run("daily", func(t *testing.T) {
		r := newRig(t, allGroups...)
		r.useMintedIP(a1, false)
		r.armed()
		ctx := context.Background()
		a := r.approval("/home/x/proj", "", workerScope)
		first, err := r.m.Daily(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		r.useMintedIP(a2, false)
		next, err := r.m.Daily(ctx, a)
		if err != nil || next.RecordID == first.RecordID {
			t.Fatalf("%+v %v", next, err)
		}
		r.wantGone(first.RecordID)
		if got := ipsOf(r); len(got) != 1 || !slices.Equal(got[0], a2) {
			t.Fatalf("filter = %v, want %v", got, a2)
		}
	})
	t.Run("change", func(t *testing.T) {
		r := newRig(t, allGroups...)
		r.useMintedIP(a1, false)
		ctx := context.Background()
		r.change("req-1", "/home/x/proj", time.Hour)
		first, err := r.m.Change(ctx, "req-1", "/home/x/proj")
		if err != nil {
			t.Fatal(err)
		}
		r.useMintedIP(a2, false)
		_, err = r.m.Change(ctx, "req-1", "/home/x/proj")
		wantMintErr(t, err, "mint_failed", reloadChanged)
		r.wantGone(first.RecordID)
		if r.posts() != 1 {
			t.Fatalf("%d mints", r.posts())
		}
	})
	t.Run("unchanged list is served from memory", func(t *testing.T) {
		r := newRig(t, allGroups...)
		r.useMintedIP(a1, false)
		ctx := context.Background()
		r.change("req-1", "/home/x/proj", time.Hour)
		first, err := r.m.Change(ctx, "req-1", "/home/x/proj")
		if err != nil {
			t.Fatal(err)
		}
		again, err := r.m.Change(ctx, "req-1", "/home/x/proj")
		if err != nil || again.Token != first.Token || r.posts() != 1 {
			t.Fatalf("%+v %v", again, err)
		}
	})
}

// Current says no, and StaleIP says why, once another serve has seen the
// address move.
func TestEgressStaleIPReason(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.setEgress("203.0.113.9")
	r.armed()
	ctx := context.Background()
	first, err := r.m.Daily(ctx, r.approval("/home/x/proj", "", workerScope))
	if err != nil {
		t.Fatal(err)
	}
	if r.m.StaleIP(first.RecordID) {
		t.Fatal("a fresh token is stale")
	}
	r.setEgress("203.0.113.77")
	r.advance(6 * time.Minute)
	if _, err := r.m.Daily(ctx, r.approval("/home/x/other", "", workerScope)); err != nil {
		t.Fatal(err)
	}
	if r.m.Current(first.RecordID) || !r.m.StaleIP(first.RecordID) {
		t.Fatalf("Current %v, StaleIP %v", r.m.Current(first.RecordID), r.m.StaleIP(first.RecordID))
	}
	if r.m.StaleIP("no-such-record") {
		t.Fatal("an unknown record is stale")
	}
}

// A probe that started earlier but finishes last must not replace a newer
// answer in the cache.
func TestEgressOlderProbeDoesNotOverwriteCache(t *testing.T) {
	r := newRig(t, allGroups...)
	r.useMintedIP(nil, true)
	r.setEgress("203.0.113.77")
	r.armed()
	ctx := context.Background()
	release, started := make(chan struct{}), make(chan struct{})
	r.mu.Lock()
	r.egressHook = func(n int) string {
		if n != 1 {
			return ""
		}
		close(started)
		<-release
		return "203.0.113.9" // the old answer, delivered late
	}
	r.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := r.m.Daily(ctx, r.approval("/home/x/slow", "", workerScope))
		done <- err
	}()
	<-started
	r.advance(time.Minute) // a newer probe starts later and finishes first
	if _, err := r.m.Daily(ctx, r.approval("/home/x/fast", "", workerScope)); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// 5m30s after the older probe started, the newer one (4m30s) is still
	// cached; the older one's answer would have expired.
	r.advance(4*time.Minute + 30*time.Second)
	if _, err := r.m.Daily(ctx, r.approval("/home/x/fast", "", workerScope)); err != nil {
		t.Fatal(err)
	}
	if r.probes() != 2 {
		t.Fatalf("%d probes: the cache was overwritten by the older probe", r.probes())
	}
}
