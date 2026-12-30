// Package ghfake is an in-memory GitHub App API for tests. It is a real HTTP
// server speaking what ghapi expects, and it enforces the rules opgate
// depends on: the app JWT, the installation's permission and repository
// bounds, suspension, one-hour expiry and revocation.
package ghfake

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghapi"
)

const (
	tokenLifetime = time.Hour
	maxJWTAhead   = 10 * time.Minute
)

var levels = map[string]int{"read": 1, "write": 2, "admin": 3}

type app struct {
	pub   *rsa.PublicKey
	inst  ghapi.Installation
	repos []string
}

type token struct {
	value   string
	expires time.Time
	revoked bool
}

type Server struct {
	srv *httptest.Server

	mu         sync.Mutex
	apps       map[string]app // by client ID
	tokens     []*token       // in issue order
	calls      []string
	failStatus int
	now        time.Time // zero means the real clock
	block      *blocker  // holds the next token create, once
	// widenRepos and widenPerms are added to the next created token's
	// answer, once, as a misbehaving GitHub would.
	widenRepos []string
	widenPerms map[string]string
}

type blocker struct {
	arrived, release chan struct{}
	once             sync.Once
}

func New(t testing.TB) *Server {
	s := &Server{apps: map[string]app{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

// URL is the base URL to give ghapi.NewHTTP, in place of ghapi.DefaultBaseURL.
func (s *Server) URL() string { return s.srv.URL }

// AddApp registers an app with one installation. repos are the repositories
// of a "selected" installation; an "all" installation accepts any name.
func (s *Server) AddApp(clientID string, pub *rsa.PublicKey, inst ghapi.Installation, repos ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst.Permissions = maps.Clone(inst.Permissions)
	s.apps[clientID] = app{pub: pub, inst: inst, repos: slices.Clone(repos)}
}

// Live returns the values of the tokens not yet revoked, in issue order.
func (s *Server) Live() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, t := range s.tokens {
		if !t.revoked {
			out = append(out, t.value)
		}
	}
	return out
}

// FailNext makes the next call answer status, before authentication.
func (s *Server) FailNext(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStatus = status
}

// WidenNext makes the next token create answer with these repositories
// and permissions beyond what was requested (the token still issues).
func (s *Server) WidenNext(repos []string, perms map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.widenRepos, s.widenPerms = slices.Clone(repos), maps.Clone(perms)
}

// SetNow freezes the fake's clock, which sets token expiry and judges JWTs.
func (s *Server) SetNow(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// BlockCreate holds the next token create before the fake handles it, so a
// test can act while a mint is in flight. arrived closes once that request
// is in; release lets it through and may be called more than once.
func (s *Server) BlockCreate() (arrived <-chan struct{}, release func()) {
	b := &blocker{arrived: make(chan struct{}), release: make(chan struct{})}
	s.mu.Lock()
	s.block = b
	s.mu.Unlock()
	return b.arrived, func() { b.once.Do(func() { close(b.release) }) }
}

// Calls returns every request received, as "METHOD /path".
func (s *Server) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *Server) clock() time.Time {
	if s.now.IsZero() {
		return time.Now()
	}
	return s.now
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"message": msg})
}

func (s *Server) serve(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/access_tokens") {
		s.mu.Lock()
		b := s.block
		s.block = nil
		s.mu.Unlock()
		if b != nil {
			close(b.arrived)
			<-b.release
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, req.Method+" "+req.URL.Path)
	// Only API paths take an injected failure: a probe of "/" from another
	// process on the host (an editor's port detection, for one) must not
	// use up the failure a test set for the client's next call.
	if st := s.failStatus; st != 0 && req.URL.Path != "/" {
		s.failStatus = 0
		fail(w, st, "injected failure")
		return
	}
	bearer, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !ok {
		fail(w, 401, "Requires authentication")
		return
	}
	if req.URL.Path == "/installation/token" && req.Method == http.MethodDelete {
		s.revoke(w, bearer)
		return
	}
	segs := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	if len(segs) < 3 || segs[0] != "app" || segs[1] != "installations" {
		fail(w, 404, "Not Found")
		return
	}
	a, ok := s.authApp(bearer)
	if !ok {
		fail(w, 401, "A JSON web token could not be decoded")
		return
	}
	if segs[2] != strconv.FormatInt(a.inst.ID, 10) {
		fail(w, 404, "Not Found")
		return
	}
	switch {
	case len(segs) == 3 && req.Method == http.MethodGet:
		s.installation(w, a)
	case len(segs) == 4 && segs[3] == "access_tokens" && req.Method == http.MethodPost:
		s.createToken(w, req, a)
	default:
		fail(w, 404, "Not Found")
	}
}

// authApp returns the app whose key signed jwt, if the JWT is RS256, unexpired
// and expires no more than 10 minutes ahead.
func (s *Server) authApp(jwt string) (app, bool) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return app{}, false
	}
	var header struct {
		Alg string `json:"alg"`
	}
	var claims struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}
	for i, v := range []any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(raw, v) != nil {
			return app{}, false
		}
	}
	a, ok := s.apps[claims.Iss]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if !ok || err != nil || header.Alg != "RS256" {
		return app{}, false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(a.pub, crypto.SHA256, sum[:], sig) != nil {
		return app{}, false
	}
	now := s.clock()
	exp := time.Unix(claims.Exp, 0)
	if !exp.After(now) || exp.After(now.Add(maxJWTAhead)) || time.Unix(claims.Iat, 0).After(now) {
		return app{}, false
	}
	return a, true
}

func (s *Server) installation(w http.ResponseWriter, a app) {
	var suspended any
	if a.inst.Suspended {
		suspended = s.clock().UTC().Format(time.RFC3339)
	}
	reply(w, 200, map[string]any{
		"id":                   a.inst.ID,
		"account":              map[string]any{"login": a.inst.Account, "type": a.inst.AccountType},
		"permissions":          a.inst.Permissions,
		"repository_selection": a.inst.RepositorySelection,
		"suspended_at":         suspended,
	})
}

// granted reports whether the installation holds name at level or higher.
// Every app holds metadata: read.
func (a app) granted(name, level string) bool {
	have := levels[a.inst.Permissions[name]]
	if name == "metadata" {
		have = max(have, levels["read"])
	}
	return levels[level] > 0 && levels[level] <= have
}

func (s *Server) createToken(w http.ResponseWriter, req *http.Request, a app) {
	if a.inst.Suspended {
		fail(w, 403, "This installation has been suspended")
		return
	}
	var in ghapi.TokenSpec
	if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
		fail(w, 400, "Problems parsing JSON")
		return
	}
	perms := in.Permissions
	if len(perms) == 0 {
		perms = a.inst.Permissions
	}
	for name, level := range perms {
		if !a.granted(name, level) {
			fail(w, 422, "The permissions requested are not granted to this installation.")
			return
		}
	}
	selected := a.inst.RepositorySelection == "selected"
	if selected {
		for _, r := range in.Repositories {
			if !slices.ContainsFunc(a.repos, func(have string) bool { return strings.EqualFold(have, r) }) {
				fail(w, 422, "There is at least one repository that does not exist or is not accessible to the parent installation.")
				return
			}
		}
	}
	t := &token{
		value:   fmt.Sprintf("ghs_fake_%d", len(s.tokens)+1),
		expires: s.clock().Add(tokenLifetime).UTC().Truncate(time.Second),
	}
	s.tokens = append(s.tokens, t)
	perms = maps.Clone(perms)
	maps.Copy(perms, s.widenPerms)
	names := append(slices.Clone(in.Repositories), s.widenRepos...)
	s.widenRepos, s.widenPerms = nil, nil
	out := map[string]any{
		"token":                t.value,
		"expires_at":           t.expires.Format(time.RFC3339),
		"permissions":          perms,
		"repository_selection": a.inst.RepositorySelection,
	}
	if len(names) > 0 {
		out["repository_selection"] = "selected"
		var repos []map[string]any
		for i, r := range names {
			repos = append(repos, repository(i+1, a.inst, r))
		}
		out["repositories"] = repos
	}
	reply(w, 201, out)
}

// repoLinks are the URL fields of a GitHub repository object.
var repoLinks = strings.Fields(`archive assignees blobs branches clone collaborators comments
	commits compare contents contributors deployments downloads events forks git_commits
	git_refs git_tags git hooks html issue_comment issue_events issues keys labels languages
	merges milestones mirror notifications pulls releases ssh stargazers statuses
	subscribers subscription svn tags teams trees`)

// repository is a full repository object, as large as GitHub's: a token
// response carries one per repository, and clients must cope with the size.
func repository(id int, inst ghapi.Installation, name string) map[string]any {
	full := inst.Account + "/" + name
	base := "https://api.github.invalid/repos/" + full
	r := map[string]any{
		"id": id, "node_id": fmt.Sprintf("R_fake_%d", id), "name": name, "full_name": full,
		"private": true, "description": "example repository", "default_branch": "main",
		"owner": map[string]any{"login": inst.Account, "type": inst.AccountType,
			"url": "https://api.github.invalid/users/" + inst.Account},
		"permissions": map[string]bool{"admin": false, "push": true, "pull": true},
		"url":         base,
	}
	for _, l := range repoLinks {
		r[l+"_url"] = base + "/" + l + "{/sha}"
	}
	return r
}

func (s *Server) revoke(w http.ResponseWriter, bearer string) {
	for _, t := range s.tokens {
		if t.value == bearer && !t.revoked && s.clock().Before(t.expires) {
			t.revoked = true
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	fail(w, 401, "Bad credentials")
}
