package cfmint_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const workerScope = `{"minter":"main","workers":{"worker-a":["Workers Editor"]}}`

// noZones refuses every zone: the scopes in these tests name none.
type noZones struct{}

func (noZones) ZoneID(context.Context, string, string) (string, error) {
	return "", errors.New("no zones in this test")
}

// approval is the owner's approval of scope for project, resolved the way
// approval time resolves it, against the fake's permission groups.
func (r *rig) approval(project, origin, scope string) store.CFScopeApproval {
	r.t.Helper()
	s, err := cfscope.Parse([]byte(scope))
	if err != nil {
		r.t.Fatal(err)
	}
	account, err := s.ForProject(cfapi.KindAccount, acct)
	if err != nil {
		r.t.Fatal(err)
	}
	s.Accounts[0].AccountID = account
	groups := cffake.DefaultGroups()
	d, err := cfscope.NewDenier(groups, nil, cfapi.KindAccount)
	if err != nil {
		r.t.Fatal(err)
	}
	policies, err := cfscope.Resolve(context.Background(), s, groups, d, noZones{})
	if err != nil {
		r.t.Fatal(err)
	}
	pj, err := json.Marshal(policies)
	if err != nil {
		r.t.Fatal(err)
	}
	a := store.CFScopeApproval{Project: project, Origin: origin, Minter: "main", Digest: s.Digest(), AccountID: account,
		Mode: "daily", Scope: s.Canonical(), Policies: pj, ApprovedAt: time.Now()}
	// Stored as approval time stores it: Daily records a token only while
	// the approval it minted from is still the project's.
	if err := r.st.UpdateCF(func(st *store.CFState) error {
		st.Scopes = slices.DeleteFunc(st.Scopes, func(x store.CFScopeApproval) bool { return x.Project == project })
		st.Scopes = append(st.Scopes, a)
		return nil
	}); err != nil {
		r.t.Fatal(err)
	}
	return a
}

func (r *rig) setArm(until time.Time, epoch, all uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.arm = cfmint.ArmState{Until: until, Epoch: epoch, AllEpoch: all}
}

func (r *rig) armed() { r.setArm(time.Now().Add(time.Hour).Truncate(time.Second), 7, 3) }

func (r *rig) bumpArm() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.arm.Epoch++
}

func (r *rig) bumpAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.arm.AllEpoch++
}

func (r *rig) eventsOf(typ string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.events {
		if e.Type == typ {
			out = append(out, fmt.Sprintf("%+v %+v", e, *e.CF))
		}
	}
	return out
}

func (r *rig) allEvents() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	for _, e := range r.events {
		fmt.Fprintf(&b, "%+v\n", e)
		if e.CF != nil {
			fmt.Fprintf(&b, "%+v\n", *e.CF)
		}
	}
	return b.String()
}

func (r *rig) posts() int { return r.fake.Calls("POST", "/accounts/"+acct+"/tokens") }

func wantMintErr(t *testing.T, err error, word, detail string) {
	t.Helper()
	var me *cfmint.Error
	if !errors.As(err, &me) || me.Word != word || !strings.Contains(me.Detail, detail) {
		t.Fatalf("err = %v, want %s containing %q", err, word, detail)
	}
}

func TestDailyLockedWhenArmOff(t *testing.T) {
	r := newRig(t, allGroups...)
	_, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	wantMintErr(t, err, "locked", "daily arm is off")
	if r.posts() != 0 {
		t.Fatal("minted with the arm off")
	}
}

func TestDailyMintsOnceAndReuses(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.approval("/home/x/proj", "", workerScope)
	first, err := r.m.Daily(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if first.Token == "" || first.RecordID == "" || first.AccountID != acct || !first.Expires.Equal(r.arm.Until) {
		t.Fatalf("served %+v", first)
	}
	second, err := r.m.Daily(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatalf("second call served %+v, want %+v", second, first)
	}
	if n := r.posts(); n != 1 {
		t.Fatalf("%d mints, want 1", n)
	}
	toks := r.st.CF().Tokens
	if len(toks) != 1 {
		t.Fatalf("records = %+v", toks)
	}
	rec := toks[0]
	if rec.ID != first.RecordID || rec.Mode != "daily" || rec.Minter != "main" || rec.Project != "/home/x/proj" ||
		rec.ArmEpoch != 7 || rec.AllEpoch != 3 || !rec.Expires.Equal(r.arm.Until) || rec.Deleting || !rec.GraceUntil.IsZero() {
		t.Fatalf("record = %+v", rec)
	}
	// The minter stays in memory while the token it minted is live.
	if !r.m.Held("main") || !r.m.Loaded("main") {
		t.Fatal("the minter was dropped while its daily token is live")
	}
	if ev := r.eventsOf("cf-mint"); len(ev) != 1 || !strings.Contains(ev[0], first.RecordID) {
		t.Fatalf("cf-mint events: %v", ev)
	}
	// Reuse needs no seal: the value and the minter are in memory.
	r.locked = true
	if again, err := r.m.Daily(context.Background(), a); err != nil || again != first {
		t.Fatalf("reuse with the seal closed: %+v %v", again, err)
	}
}

// Review Focus 2.
func TestDailyConcurrentMintOnce(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.approval("/home/x/proj", "", workerScope)
	var wg sync.WaitGroup
	got := make([]cfmint.Served, 8)
	errs := make([]error, 8)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = r.m.Daily(context.Background(), a)
		}()
	}
	wg.Wait()
	for i := range got {
		if errs[i] != nil || got[i] != got[0] || got[i].Token == "" {
			t.Fatalf("caller %d: %+v %v; caller 0: %+v", i, got[i], errs[i], got[0])
		}
	}
	if live := r.fake.Live(); len(live) != 1 {
		t.Fatalf("live tokens = %+v", live)
	}
	if n := r.posts(); n != 1 {
		t.Fatalf("%d mints, want 1", n)
	}
}

func TestDailyNameAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	long := strings.Repeat("p", 50)
	for _, c := range []struct{ project, origin, want string }{
		{"/home/x/proj", "", "opgate host-a proj daily 2026-12-08"},
		{"remote:mac-dev:/Users/x/proj", "mac-dev", "opgate host-a mac-dev:proj daily 2026-12-08"},
		{"/home/x/" + long, "", "opgate host-a " + long[:40] + " daily 2026-12-08"},
	} {
		t.Run(c.want, func(t *testing.T) {
			r := newRig(t, allGroups...)
			r.now = func() time.Time { return now }
			r.fake.SetNow(func() time.Time { return now })
			until := now.Add(8 * time.Hour)
			r.setArm(until, 1, 1)
			s, err := r.m.Daily(context.Background(), r.approval(c.project, c.origin, workerScope))
			if err != nil {
				t.Fatal(err)
			}
			live := r.fake.Live()
			if len(live) != 1 || live[0].Name != c.want || !live[0].ExpiresOn.Equal(until) || !s.Expires.Equal(until) {
				t.Fatalf("live = %+v, served expiry %v; want name %q expiring %v", live, s.Expires, c.want, until)
			}
			rec := r.st.CF().Tokens[0]
			if rec.Name != c.want || rec.Project != c.project || rec.Origin != c.origin {
				t.Fatalf("record = %+v", rec)
			}
		})
	}
}

func TestDailyLockedDuringMint(t *testing.T) {
	for name, bump := range map[string]func(*rig){"arm": (*rig).bumpArm, "all": (*rig).bumpAll} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, allGroups...)
			r.armed()
			r.fake.SetCreateHook(func() { bump(r) })
			_, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
			wantMintErr(t, err, "locked", "")
			if live := r.fake.Live(); len(live) != 0 {
				t.Fatalf("the token minted during a lock is live: %+v", live)
			}
			if toks := r.st.CF().Tokens; len(toks) != 0 {
				t.Fatalf("records = %+v", toks)
			}
			if r.m.Held("main") {
				t.Fatal("the minter is held for a token that was deleted")
			}
			if len(r.eventsOf("cf-delete")) != 1 {
				t.Fatalf("no cf-delete: %s", r.allEvents())
			}
		})
	}
}

func TestDaily5xxNoFallback(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	r.fake.FailNext(1, 502)
	_, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	wantMintErr(t, err, "mint_failed", "Cloudflare returned 502")
	if n := r.posts(); n != 1 {
		t.Fatalf("%d mint attempts, want 1", n)
	}
	if len(r.fake.Live()) != 0 || len(r.st.CF().Tokens) != 0 {
		t.Fatal("a token or record exists after a failed mint")
	}
	if strings.Contains(err.Error(), r.token) {
		t.Fatal("the minter is in the error")
	}

	// Unreachable: the cause, and still no fallback.
	r.api = cfapi.NewHTTP("http://127.0.0.1:1/client/v4", nil)
	r.build()
	_, err = r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	wantMintErr(t, err, "mint_failed", "Cloudflare unreachable: ")
}

func TestDailyErrorWords(t *testing.T) {
	ctx := context.Background()
	t.Run("ip refusal", func(t *testing.T) {
		r := newRig(t, allGroups...)
		r.armed()
		r.fake.SetIPFilter(r.token, "198.51.100.0/24")
		_, err := r.m.Daily(ctx, r.approval("/home/x/proj", "", workerScope))
		wantMintErr(t, err, "mint_failed", "minter refused from an unknown address; edit the minter's IP filter in the Cloudflare dashboard")
	})
	t.Run("minter rejected", func(t *testing.T) {
		r := newRig(t, allGroups...)
		r.armed()
		r.sealed[cfmint.SealName("main")] = []byte("cfm-not-a-token")
		_, err := r.m.Daily(ctx, r.approval("/home/x/proj", "", workerScope))
		wantMintErr(t, err, "mint_failed", "401")
		if strings.Contains(err.Error(), "cfm-not-a-token") {
			t.Fatal("the minter is in the error")
		}
	})
	t.Run("group the minter lacks", func(t *testing.T) {
		r := newRig(t, allGroups...)
		r.armed()
		_, err := r.m.Daily(ctx, r.approval("/home/x/proj", "", `{"minter":"main","account":["Access: Apps and Policies Write"]}`))
		wantMintErr(t, err, "scope_unsupported", "Access: Apps and Policies Write")
	})
	t.Run("unknown group", func(t *testing.T) {
		r := newRig(t, allGroups...)
		r.armed()
		a := r.approval("/home/x/proj", "", workerScope)
		a.Policies = json.RawMessage(`[{"effect":"allow","permission_groups":[{"id":"pg-gone"}],"resources":{"com.cloudflare.api.account.` + acct + `":"*"}}]`)
		_, err := r.m.Daily(ctx, a)
		wantMintErr(t, err, "scope_unsupported", "pg-gone")
	})
	t.Run("403 naming no resource", func(t *testing.T) {
		r := newRig(t, allGroups...)
		r.armed()
		r.fake.FailNext(1, 403)
		_, err := r.m.Daily(ctx, r.approval("/home/x/proj", "", workerScope))
		wantMintErr(t, err, "mint_failed", "injected failure")
	})
	t.Run("seal closed, minter not in memory", func(t *testing.T) {
		r := newRig(t, allGroups...)
		r.armed()
		r.locked = true
		_, err := r.m.Daily(ctx, r.approval("/home/x/proj", "", workerScope))
		wantMintErr(t, err, "locked", "")
	})
}

func TestDailyScopeEnforced(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	s, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	if err != nil {
		t.Fatal(err)
	}
	resource := func(worker string) string {
		_, nested := cfapi.WorkerResource(acct, worker)
		for k := range nested {
			return k
		}
		t.Fatal("no nested resource")
		return ""
	}
	if !r.fake.Can(s.Token, cfapi.GroupWorkersEditor, resource("worker-a")) {
		t.Fatal("the served token cannot edit the Worker its scope names")
	}
	if r.fake.Can(s.Token, cfapi.GroupWorkersEditor, resource("worker-b")) {
		t.Fatal("the served token can edit a Worker its scope does not name")
	}
}

// Ruling F13: only a record that is neither being replaced nor deleted is
// reused; any epoch change also means a new token.
func TestDailyReuseRules(t *testing.T) {
	for name, change := range map[string]func(r *rig){
		"grace": func(r *rig) {
			_ = r.st.UpdateCF(func(s *store.CFState) error { s.Tokens[0].GraceUntil = time.Now().Add(15 * time.Minute); return nil })
		},
		"deleting": func(r *rig) {
			_ = r.st.UpdateCF(func(s *store.CFState) error { s.Tokens[0].Deleting = true; return nil })
		},
		"arm epoch": (*rig).bumpArm,
		"all epoch": (*rig).bumpAll,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, allGroups...)
			r.armed()
			a := r.approval("/home/x/proj", "", workerScope)
			first, err := r.m.Daily(context.Background(), a)
			if err != nil {
				t.Fatal(err)
			}
			change(r)
			second, err := r.m.Daily(context.Background(), a)
			if err != nil {
				t.Fatal(err)
			}
			if second.Token == first.Token || second.RecordID == first.RecordID || r.posts() != 2 {
				t.Fatalf("reused %+v after %s (%d mints)", second, name, r.posts())
			}
		})
	}
}

// A minted value is the caller's alone: not in a record, an event or the
// state file.
func TestDailyValueOnlyServed(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	s, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	if err != nil {
		t.Fatal(err)
	}
	state, err := os.ReadFile(filepath.Join(r.dir, "cloudflare.json"))
	if err != nil {
		t.Fatal(err)
	}
	for what, text := range map[string]string{
		"state file": string(state),
		"records":    fmt.Sprintf("%+v", r.st.CF()),
		"events":     r.allEvents(),
	} {
		if strings.Contains(text, s.Token) {
			t.Errorf("the token value is in the %s", what)
		}
		if strings.Contains(text, r.token) {
			t.Errorf("the minter value is in the %s", what)
		}
	}
}

// Review fix 1: a lock that lands after the post-create check but before
// the record write must still be caught. Arm is bumped on its second call
// after the create, which is the check made with the record write.
func TestDailyLockedBeforeRecord(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	created, post := false, 0
	r.fake.SetCreateHook(func() { r.mu.Lock(); created = true; r.mu.Unlock() })
	r.onArm = func(int) {
		if created {
			if post++; post == 2 {
				r.arm.Epoch++
			}
		}
	}
	s, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	wantMintErr(t, err, "locked", "")
	if s.Token != "" {
		t.Fatal("a token was served")
	}
	if live := r.fake.Live(); len(live) != 0 {
		t.Fatalf("live = %+v", live)
	}
	if toks := r.st.CF().Tokens; len(toks) != 0 {
		t.Fatalf("records = %+v", toks)
	}
	if len(r.eventsOf("cf-delete")) != 1 {
		t.Fatalf("no cf-delete: %s", r.allEvents())
	}
}

// Current says whether a served record may still be handed out: the check
// the daemon makes just before answering.
func TestDailyCurrent(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	s, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	if err != nil {
		t.Fatal(err)
	}
	if !r.m.Current(s.RecordID) {
		t.Fatal("a fresh record is not current")
	}
	r.bumpArm()
	if r.m.Current(s.RecordID) {
		t.Fatal("a record from an ended arm is current")
	}
	r.armed()
	_ = r.st.UpdateCF(func(st *store.CFState) error { st.Tokens[0].Deleting = true; return nil })
	if r.m.Current(s.RecordID) || r.m.Current("no-such-record") {
		t.Fatal("a deleting or missing record is current")
	}
}

// Review fix 3: Cloudflare's generic "resource" wording is not a scope
// problem.
func TestDailyGenericResourceMessage(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	r.fake.FailNextMessage(1, 403, "Unauthorized to access requested resource")
	_, err := r.m.Daily(context.Background(), r.approval("/home/x/proj", "", workerScope))
	wantMintErr(t, err, "mint_failed", "Unauthorized to access requested resource")
}

// Review fix 4: the longest host label, remote name and project label still
// give a name Cloudflare accepts (at most 120 characters).
func TestDailyNameFitsLimit(t *testing.T) {
	r := newRig(t, allGroups...)
	r.cfg.HostLabel = strings.Repeat("h", 32)
	r.armed()
	origin := strings.Repeat("m", 60)
	project := "remote:" + origin + ":/Users/x/" + strings.Repeat("p", 60)
	if _, err := r.m.Daily(context.Background(), r.approval(project, origin, workerScope)); err != nil {
		t.Fatal(err)
	}
	name := r.fake.Live()[0].Name
	date := time.Now().UTC().Format("2006-01-02")
	if len(name) > 120 || !strings.HasPrefix(name, "opgate "+r.cfg.HostLabel+" mmm") || !strings.HasSuffix(name, " daily "+date) {
		t.Fatalf("name %q (%d bytes)", name, len(name))
	}
}

// Review fix 5: a caller waiting behind another's mint stops waiting when
// its context ends; the mint itself completes and is reused.
func TestDailyWaiterHonoursContext(t *testing.T) {
	r := newRig(t, allGroups...)
	r.armed()
	a := r.approval("/home/x/proj", "", workerScope)
	entered, release := make(chan struct{}), make(chan struct{})
	once := sync.Once{}
	r.fake.SetCreateHook(func() { once.Do(func() { close(entered); <-release }) })
	first := make(chan error, 1)
	go func() { _, err := r.m.Daily(context.Background(), a); first <- err }()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := r.m.Daily(ctx, a)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the waiter took %v", took)
	}
	wantMintErr(t, err, "unavailable", "")
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if _, err := r.m.Daily(context.Background(), a); err != nil || r.posts() != 1 {
		t.Fatalf("reuse: %v, %d mints", err, r.posts())
	}
}
