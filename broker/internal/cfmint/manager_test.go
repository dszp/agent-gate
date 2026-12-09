package cfmint_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const acct = "0123456789abcdef0123456789abcdef"

type rig struct {
	t      *testing.T
	fake   *cffake.Server
	st     *store.Store
	m      *cfmint.Manager
	token  string
	mu     sync.Mutex
	events []audit.Event
	api    cfapi.Client
	cfg    *config.Cloudflare
	sealed map[string][]byte
	locked bool
	dir    string
	arm    cfmint.ArmState
	now    func() time.Time
	// onArm runs inside each Arm call, with r.mu held, given the call count.
	onArm    func(call int)
	armCalls int
	// egress is what the injected probe reports: egressIP, or egressErr.
	egressIP    string
	egressErr   error
	egressCalls int
	// egressHook runs in each probe, outside r.mu, given the call number; a
	// non-empty result replaces the address that probe reports.
	egressHook func(n int) string
	// vault is the fake 1Password the stored-mode writer reaches.
	vault *fakeVault
	// saReads counts ProjectToken reads, by vault; saErr, when set, is
	// what ProjectToken answers with the seal open.
	saReads map[string]int
	saErr   error
}

func newRig(t *testing.T, groups ...string) *rig {
	t.Helper()
	r := &rig{t: t, fake: cffake.New(t), sealed: map[string][]byte{}, now: time.Now, vault: &fakeVault{items: map[string]cfmint.StoredItem{}}}
	r.dir = filepath.Join(t.TempDir(), "state")
	st, err := store.Open(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	r.st = st
	r.token = r.fake.AddMinter(cfapi.KindAccount, acct, groups...)
	r.api = cfapi.NewHTTP(r.fake.URL(), nil)
	r.cfg = &config.Cloudflare{HostLabel: "host-a", Minters: map[string]config.CFMinter{
		"main": {Name: "main", Kind: "account", Label: "Cloudflare: main", AccountID: acct},
	}}
	r.sealed[cfmint.SealName("main")] = []byte(r.token)
	r.build()
	r.verified()
	return r
}

// verified records "main" as a verification would: active, with the fake's
// permission groups. Every mint checks it before it reaches Cloudflare.
func (r *rig) verified() {
	r.t.Helper()
	var groups []store.CFGroup
	for _, g := range cffake.DefaultGroups() {
		groups = append(groups, store.CFGroup{ID: g.ID, Name: g.Name, Scopes: g.Scopes})
	}
	if err := r.st.UpdateCF(func(s *store.CFState) error {
		s.Minters = map[string]store.CFMinterStatus{"main": {Status: "active", Groups: groups}}
		return nil
	}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) build() {
	r.m = cfmint.New(cfmint.Deps{
		API: r.api, Store: r.st,
		Sealed: func(name string) ([]byte, error) {
			if r.locked {
				return nil, seal.ErrLocked
			}
			v, ok := r.sealed[name]
			if !ok {
				return nil, os.ErrNotExist
			}
			return append([]byte(nil), v...), nil
		},
		Config: func() *config.Cloudflare { return r.cfg },
		Arm: func() cfmint.ArmState {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.armCalls++
			if r.onArm != nil {
				r.onArm(r.armCalls)
			}
			return r.arm
		},
		Log:   func(e audit.Event) { r.mu.Lock(); r.events = append(r.events, e); r.mu.Unlock() },
		Now:   func() time.Time { return r.now() },
		Vault: r.vault.writer,
		ProjectToken: func(vaultID string) ([]byte, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.saReads == nil {
				r.saReads = map[string]int{}
			}
			r.saReads[vaultID]++
			if r.locked {
				return nil, seal.ErrLocked
			}
			if r.saErr != nil {
				return nil, r.saErr
			}
			return []byte("ops_example-service-account"), nil
		},
		Egress: func(context.Context) (netip.Addr, error) {
			r.mu.Lock()
			r.egressCalls++
			n, hook, ip, eerr := r.egressCalls, r.egressHook, r.egressIP, r.egressErr
			r.mu.Unlock()
			if hook != nil {
				if v := hook(n); v != "" {
					ip = v
				}
			}
			if eerr != nil {
				return netip.Addr{}, eerr
			}
			return netip.ParseAddr(ip)
		},
	})
}

var allGroups = []string{cfapi.GroupWorkersEditor, cfapi.GroupWorkersScriptsWrite}

func (r *rig) status() store.CFMinterStatus { return r.st.CF().Minters["main"] }

func TestVerifyRecordsStatusAndGroups(t *testing.T) {
	r := newRig(t, allGroups...)
	st, err := r.m.Verify(context.Background(), "main")
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != "active" || st.LastError != "" || st.VerifiedAt.IsZero() {
		t.Fatalf("status: %+v", st)
	}
	got := r.status()
	// An account minter's listing: every group but the user-level ones.
	want := slices.DeleteFunc(cffake.DefaultGroups(), func(g cfapi.PermissionGroup) bool { return cfapi.BuiltinUserLevel(g.Name) })
	if got.Status != "active" || len(got.Groups) != len(want) {
		t.Fatalf("stored: %+v", got)
	}
	if len(r.events) != 1 || r.events[0].Type != "cf-minter-verify" || r.events[0].CF.Minter != "main" || r.events[0].Result != "ok" {
		t.Fatalf("events: %+v", r.events)
	}
	if r.m.Loaded("main") {
		t.Fatal("Verify alone kept the minter in memory")
	}
	if n := r.fake.Calls("GET", "/accounts/"+acct+"/tokens/verify"); n != 1 {
		t.Fatalf("verify calls: %d", n)
	}
}

func TestVerifyDenyMismatchFails(t *testing.T) {
	r := newRig(t, allGroups...)
	var gs []cfapi.PermissionGroup
	for _, g := range cffake.DefaultGroups() {
		if g.Name != "Billing Read" {
			gs = append(gs, g)
		}
	}
	r.fake.SetGroups(gs)
	st, err := r.m.Verify(context.Background(), "main")
	if err != nil {
		t.Fatal(err)
	}
	want := `failed: deny-list entry "Billing Read" matches no permission group`
	if st.Status != want || r.status().Status != want {
		t.Fatalf("status %q, stored %q", st.Status, r.status().Status)
	}
	if r.events[0].Result != "failed" {
		t.Fatalf("event: %+v", r.events[0])
	}
}

func TestVerifyFailsOnAPIError(t *testing.T) {
	r := newRig(t, allGroups...)
	r.fake.FailNext(1, 500)
	st, err := r.m.Verify(context.Background(), "main")
	if err != nil || !strings.HasPrefix(st.Status, "failed: ") || r.status().Status != st.Status {
		t.Fatalf("%+v %v", st, err)
	}
	// A later good verify clears the failure.
	st, err = r.m.Verify(context.Background(), "main")
	if err != nil || st.Status != "active" || st.LastError != "" {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestVerifyIPRefused(t *testing.T) {
	r := newRig(t, allGroups...)
	r.fake.SetIPFilter(r.token, "198.51.100.0/24")
	r.fake.SetClientIP("192.0.2.10")
	r.m = cfmint.New(cfmint.Deps{API: r.api, Store: r.st, Sealed: func(string) ([]byte, error) { return []byte(r.token), nil },
		Config: func() *config.Cloudflare { return r.cfg }, Log: func(audit.Event) {}, ClientIP: func() string { return "192.0.2.10" }})
	st, err := r.m.Verify(context.Background(), "main")
	if err != nil {
		t.Fatal(err)
	}
	want := "minter refused from 192.0.2.10; edit the minter's IP filter in the Cloudflare dashboard"
	if st.LastError != want || !strings.HasPrefix(st.Status, "failed: ") || r.status().LastError != want {
		t.Fatalf("%+v", st)
	}
}

func TestVerifyRevokedMinterIsNotIPRefusal(t *testing.T) {
	r := newRig(t, allGroups...)
	r.sealed[cfmint.SealName("main")] = []byte("revoked-minter-value")
	st, err := r.m.Verify(context.Background(), "main")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(st.Status, "failed: ") || !strings.Contains(st.LastError, "Invalid access token") ||
		strings.Contains(st.LastError, "IP filter") {
		t.Fatalf("%+v", st)
	}
}

func TestVerifyUnknownLockedAndNotEnrolled(t *testing.T) {
	r := newRig(t, allGroups...)
	ctx := context.Background()
	before := r.status()
	for name, tc := range map[string]struct {
		minter, word string
		setup        func()
	}{
		"unknown":      {"nope", "bad_request", func() {}},
		"locked":       {"main", "locked", func() { r.locked = true }},
		"not enrolled": {"main", "not_enrolled", func() { r.locked = false; delete(r.sealed, cfmint.SealName("main")) }},
	} {
		tc.setup()
		_, err := r.m.Verify(ctx, tc.minter)
		var ce *cfmint.Error
		if !errors.As(err, &ce) || ce.Word != tc.word {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if got := r.st.CF().Minters; len(got) != 1 || !reflect.DeepEqual(got["main"], before) {
		t.Fatal("a refused verify wrote a status")
	}
}

func TestVerifyUsesLoadedMinterWithoutSeal(t *testing.T) {
	r := newRig(t, allGroups...)
	if err := r.m.Load("main", "arm-verify"); err != nil {
		t.Fatal(err)
	}
	r.locked = true // the seal closes before the network call runs
	if st, err := r.m.Verify(context.Background(), "main"); err != nil || st.Status != "active" {
		t.Fatalf("%+v %v", st, err)
	}
	if !r.m.Loaded("main") {
		t.Fatal("Verify dropped a minter another caller holds")
	}
	if !r.m.Release("main", "arm-verify") || r.m.Loaded("main") {
		t.Fatal("releasing the last reason must drop the minter")
	}
}

func TestHoldReleaseBookkeeping(t *testing.T) {
	r := newRig(t, allGroups...)
	for _, reason := range []string{"daily", "change abc", "change abc"} { // the same reason twice is one reason
		if err := r.m.Load("main", reason); err != nil {
			t.Fatal(err)
		}
	}
	if !r.m.Held("main") || !r.m.Loaded("main") {
		t.Fatal("not held")
	}
	if r.m.Release("main", "daily") || !r.m.Loaded("main") || !r.m.Held("main") {
		t.Fatal("releasing one of two reasons dropped the minter")
	}
	if !r.m.Release("main", "change abc") || r.m.Loaded("main") || r.m.Held("main") {
		t.Fatal("releasing the last reason must drop the minter")
	}
}

// Releasing a reason nobody holds must not drop a minter that is loaded for
// another reason, nor one that is loaded with no reason at all.
func TestReleaseUnheldIsNoop(t *testing.T) {
	r := newRig(t, allGroups...)
	if r.m.Release("main", "ghost") {
		t.Fatal("released a minter that was never loaded")
	}
	if err := r.m.Load("main", "daily"); err != nil {
		t.Fatal(err)
	}
	if r.m.Release("main", "ghost") || !r.m.Loaded("main") || !r.m.Held("main") {
		t.Fatal("releasing an unheld reason changed state")
	}
}

// An unrelated Verify, finishing while another caller holds the minter, must
// leave it loaded: the old drop-if-idle misfired here.
func TestVerifyLeavesOthersHoldAlone(t *testing.T) {
	r := newRig(t, allGroups...)
	if err := r.m.Load("main", "change abc"); err != nil {
		t.Fatal(err)
	}
	r.locked = true
	for i := 0; i < 3; i++ {
		if _, err := r.m.Verify(context.Background(), "main"); err != nil {
			t.Fatal(err)
		}
		if !r.m.Loaded("main") || !r.m.Held("main") {
			t.Fatalf("verify %d dropped a held minter", i)
		}
	}
}

// Overlapping verifies share one loaded copy; the last to finish drops it,
// and none sees a missing minter.
func TestOverlappingVerify(t *testing.T) {
	r := newRig(t, allGroups...)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if st, err := r.m.Verify(context.Background(), "main"); err != nil || st.Status != "active" {
				errs <- fmt.Errorf("%+v %v", st, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if r.m.Loaded("main") || r.m.Held("main") {
		t.Fatal("minter left in memory after the last verify")
	}
}

func TestLoadErrorMapping(t *testing.T) {
	r := newRig(t, allGroups...)
	for name, tc := range map[string]struct {
		err  error
		word string
	}{
		"locked":     {seal.ErrLocked, "locked"},
		"not found":  {seal.ErrNotFound, "not_enrolled"},
		"no file":    {os.ErrNotExist, "not_enrolled"},
		"other fail": {errors.New("disk exploded at /secret/path"), "mint_failed"},
	} {
		m := cfmint.New(cfmint.Deps{API: r.api, Store: r.st, Config: func() *config.Cloudflare { return r.cfg },
			Sealed: func(string) ([]byte, error) { return nil, tc.err }, Log: func(audit.Event) {}})
		err := m.Load("main", "x")
		var ce *cfmint.Error
		if !errors.As(err, &ce) || ce.Word != tc.word {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(err.Error(), "/secret/path") {
			t.Fatalf("%s: underlying detail leaked: %v", name, err)
		}
		if m.Held("main") || m.Loaded("main") {
			t.Fatalf("%s: a failed load left state", name)
		}
	}
}

func TestReloadReplacesCachedCopy(t *testing.T) {
	r := newRig(t, allGroups...)
	if err := r.m.Load("main", "enrol"); err != nil {
		t.Fatal(err)
	}
	second := r.fake.AddMinter(cfapi.KindAccount, acct, allGroups...)
	r.sealed[cfmint.SealName("main")] = []byte(second)
	if err := r.m.Load("main", "other"); err != nil { // cached: no re-read
		t.Fatal(err)
	}
	r.locked = true
	if err := r.m.Reload("main", "enrol"); err == nil {
		t.Fatal("Reload must read the seal")
	}
	r.locked = false
	if err := r.m.Reload("main", "enrol"); err != nil {
		t.Fatal(err)
	}
	r.locked = true
	if st, err := r.m.Verify(context.Background(), "main"); err != nil || st.Status != "active" {
		t.Fatalf("verify with the replacement: %+v %v", st, err)
	}
	if got := r.fake.Bearers("GET", "/accounts/"+acct+"/tokens/verify"); len(got) != 1 || got[0] != second {
		t.Fatalf("verify used %v, want the replacement", got)
	}
}

// leaky is a client whose errors carry the minter, as a buggy lower layer
// might: the manager must not pass it on.
type leaky struct{ cfapi.Client }

func (leaky) Verify(_ context.Context, m cfapi.Minter) (cfapi.Verified, error) {
	return cfapi.Verified{}, fmt.Errorf("Authorization: Bearer %s rejected", m.Token)
}

func TestMinterNeverLogged(t *testing.T) {
	for name, mode := range map[string]string{"ok": "", "api error": "api", "deny mismatch": "deny", "ip refused": "ip", "leaky client": "leaky", "locked": "locked", "unknown": "unknown"} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, allGroups...)
			minter := "main"
			switch mode {
			case "api":
				r.fake.FailNext(1, 500)
			case "deny":
				r.fake.SetGroups(cffake.DefaultGroups()[2:])
			case "ip":
				r.fake.SetIPFilter(r.token, "198.51.100.0/24")
			case "leaky":
				r.api = leaky{r.api}
				r.build()
			case "locked":
				r.locked = true
			case "unknown":
				minter = "nope"
			}
			st, err := r.m.Verify(context.Background(), minter)
			var seen []string
			if err != nil {
				seen = append(seen, err.Error())
			}
			seen = append(seen, fmt.Sprintf("%+v", st))
			if b, e := json.Marshal(r.st.CF()); e == nil {
				seen = append(seen, string(b))
			}
			for _, ev := range r.events {
				b, _ := json.Marshal(ev)
				seen = append(seen, string(b))
			}
			for _, s := range seen {
				if strings.Contains(s, r.token) {
					t.Fatalf("minter value leaked: %s", s)
				}
			}
		})
	}
}

func TestZoneID(t *testing.T) {
	r := newRig(t, cfapi.GroupZoneRead)
	want := r.fake.AddZone(acct, "example.test")
	ctx := context.Background()
	if _, err := r.m.ZoneID(ctx, "main", acct, "example.test"); err == nil {
		t.Fatal("a lookup with the minter not loaded succeeded")
	}
	if err := r.m.Load("main", "test"); err != nil {
		t.Fatal(err)
	}
	defer r.m.Release("main", "test")
	got, err := r.m.ZoneID(ctx, "main", acct, "example.test")
	if err != nil || got != want {
		t.Fatalf("ZoneID = %q, %v; want %q", got, err, want)
	}
	_, err = r.m.ZoneID(ctx, "main", acct, "missing.test")
	var ce *cfmint.Error
	if !errors.As(err, &ce) || ce.Word != "scope_unsupported" || !strings.Contains(ce.Detail, "missing.test") {
		t.Fatalf("missing zone: %v", err)
	}
	r.fake.FailNext(1, 503)
	_, err = r.m.ZoneID(ctx, "main", acct, "example.test")
	if !errors.As(err, &ce) || ce.Word != "mint_failed" || strings.Contains(err.Error(), r.token) {
		t.Fatalf("outage: %v", err)
	}
}
