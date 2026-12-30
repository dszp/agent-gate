package ghmint_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghapi"
	"github.com/dszp/agent-gate/broker/internal/ghapi/ghfake"
	"github.com/dszp/agent-gate/broker/internal/ghbox"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/ghscope"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const (
	clientID   = "Iv1.0000000000example"
	instID     = 12345678
	account    = "example-org"
	project    = "/home/user/example-project"
	repo       = "example-repo"
	fakePrefix = "ghs_fake_"

	projectScope = `{"repositories":["example-repo"],"permissions":{"contents":"write","pull_requests":"write"}}`
	changeScope  = `{"repositories":["example-repo"],"permissions":{"contents":"write","workflows":"write"}}`
)

var (
	keyOnce sync.Once
	appKey  *rsa.PrivateKey
	appPEM  []byte
)

// testKey is one RSA app key for the whole package: generating one is slow.
func testKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		appKey = k
		appPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	})
	return appKey, appPEM
}

func installation(suspended bool) ghapi.Installation {
	return ghapi.Installation{ID: instID, Account: account, AccountType: "Organization",
		Permissions:         map[string]string{"contents": "write", "pull_requests": "write", "workflows": "write", "metadata": "read"},
		RepositorySelection: "selected", Suspended: suspended}
}

type rig struct {
	t    *testing.T
	fake *ghfake.Server
	api  *ghapi.HTTP
	st   *store.Store
	dir  string
	m    *ghmint.Manager

	mu      sync.Mutex
	now     time.Time
	arm     ghmint.ArmState
	cfg     *config.GitHub
	sealed  map[string][]byte
	locked  bool
	events  []audit.Event
	revPriv []byte
}

func newRig(t *testing.T) *rig {
	t.Helper()
	key, keyPEM := testKey(t)
	r := &rig{t: t, now: time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)}
	r.fake = ghfake.New(t)
	r.fake.SetNow(r.now)
	r.fake.AddApp(clientID, &key.PublicKey, installation(false), repo, "other-repo")
	r.api = ghapi.NewHTTP(r.fake.URL(), nil)
	r.api.Now = r.clock
	r.dir = filepath.Join(t.TempDir(), "state")
	st, err := store.Open(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	r.st = st
	r.cfg = &config.GitHub{ChangeDefault: 2 * time.Hour, ChangeMax: 12 * time.Hour, Minters: map[string]config.GHMinter{
		"main": {Name: "main", Label: "GitHub: example", ClientID: clientID, InstallationID: instID, Account: account, AccountType: "Organization"},
	}}
	priv, pub, err := ghbox.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	r.revPriv = priv
	r.sealed = map[string][]byte{ghmint.SealName("main"): keyPEM, "gh-revoke-pub": pub, "gh-revoke-key": priv}
	r.arm = ghmint.ArmState{Until: r.now.Add(8 * time.Hour), Epoch: 1, AllEpoch: 1}
	r.build()
	if _, err := r.m.Verify(t.Context(), "main"); err != nil {
		t.Fatalf("verify: %v", err)
	}
	return r
}

// build makes a fresh manager over the same store, as a restart does.
func (r *rig) build() {
	r.m = ghmint.New(ghmint.Deps{
		API: r.api, Store: r.st,
		Sealed: func(name string) ([]byte, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.locked {
				return nil, seal.ErrLocked
			}
			v, ok := r.sealed[name]
			if !ok {
				return nil, seal.ErrNotFound
			}
			return slices.Clone(v), nil
		},
		SealedAlways: func(name string) ([]byte, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if name != "gh-revoke-pub" {
				return nil, errors.New("not readable while locked")
			}
			return slices.Clone(r.sealed[name]), nil
		},
		Config: func() *config.GitHub {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.cfg
		},
		Arm: func() ghmint.ArmState {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.arm
		},
		Log: func(e audit.Event) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.events = append(r.events, e)
		},
		Now: r.clock,
	})
}

func (r *rig) clock() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now
}

func (r *rig) advance(d time.Duration) {
	r.mu.Lock()
	r.now = r.now.Add(d)
	now := r.now
	r.mu.Unlock()
	r.fake.SetNow(now)
}

func (r *rig) setArm(a ghmint.ArmState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.arm = a
}

func (r *rig) setLocked(v bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.locked = v
}

// approve records the owner's approval of the project scope.
func (r *rig) approve(raw string) store.GHScopeApproval {
	r.t.Helper()
	s, err := ghscope.Parse([]byte(raw))
	if err != nil {
		r.t.Fatal(err)
	}
	a := store.GHScopeApproval{Project: project, Minter: "main", Digest: s.Digest(), Scope: s.Canonical(), ApprovedAt: r.clock(),
		Identity: ghmint.IdentityOf(r.cfg.Minters["main"])}
	if err := r.st.UpdateGH(func(g *store.GHState) error { g.Scopes = append(g.Scopes, a); return nil }); err != nil {
		r.t.Fatal(err)
	}
	return a
}

// addChange records an approved per-change request for project.
func (r *rig) addChange(id string, window time.Duration) store.GHChange {
	r.t.Helper()
	s, err := ghscope.Parse([]byte(changeScope))
	if err != nil {
		r.t.Fatal(err)
	}
	now := r.clock()
	c := store.GHChange{ID: id, Project: project, Minter: "main", Scope: s.Canonical(),
		Digest: ghscope.ChangeDigest(s.Canonical(), "main", window), Window: window,
		ApprovedAt: now, Until: now.Add(window), AllEpoch: r.arm.AllEpoch, Identity: ghmint.IdentityOf(r.cfg.Minters["main"])}
	if err := r.st.UpdateGH(func(g *store.GHState) error { g.Changes = append(g.Changes, c); return nil }); err != nil {
		r.t.Fatal(err)
	}
	return c
}

func (r *rig) tokens() []store.GHToken { return r.st.GH().Tokens }

func (r *rig) record(id string) (store.GHToken, bool) {
	for _, t := range r.tokens() {
		if t.ID == id {
			return t, true
		}
	}
	return store.GHToken{}, false
}

func (r *rig) change(id string) store.GHChange {
	for _, c := range r.st.GH().Changes {
		if c.ID == id {
			return c
		}
	}
	r.t.Fatalf("no change %s", id)
	return store.GHChange{}
}

func (r *rig) isLive(token string) bool { return slices.Contains(r.fake.Live(), token) }

// calls counts the fake's requests that start with prefix, e.g. "POST".
func (r *rig) calls(prefix string) int {
	n := 0
	for _, c := range r.fake.Calls() {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (r *rig) eventsCopy() []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

func (r *rig) auditJSON() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, err := json.Marshal(r.events)
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

// stateText is every file in the state directory, concatenated.
func (r *rig) stateText() string {
	r.t.Helper()
	var sb strings.Builder
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(r.dir, e.Name()))
		if err != nil {
			r.t.Fatal(err)
		}
		sb.Write(b)
	}
	return sb.String()
}

func wantWord(t *testing.T, err error, word string) {
	t.Helper()
	var e *ghmint.Error
	if !errors.As(err, &e) {
		t.Fatalf("error = %v, want word %q", err, word)
	}
	if e.Word != word {
		t.Fatalf("word = %q (%s), want %q", e.Word, e.Detail, word)
	}
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

type ghStateAlias = store.GHState
