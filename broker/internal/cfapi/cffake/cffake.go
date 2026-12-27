// Package cffake is an in-memory Cloudflare token API for tests. It is a
// real HTTP server speaking the envelope cfapi expects, and it enforces the
// rules opgate depends on: the subset rule, expiry and deletion, client-IP
// conditions and the token name limit. It does not enforce that a minter holds
// "API Tokens Write".
package cffake

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
)

const prefix = "/client/v4"

type record struct {
	id      string
	value   string
	minter  bool
	kind    cfapi.Kind
	account string
	groups  map[string]bool // names, held by a minter
	name    string
	policy  []cfapi.Policy // minted tokens
	expires time.Time
	deleted bool
	cond    json.RawMessage
	filter  []netip.Prefix
	seq     int
}

type call struct{ method, path, bearer string }

type zone struct{ id, account, name string }

type Server struct {
	t   testing.TB
	srv *httptest.Server

	mu         sync.Mutex
	groups     []cfapi.PermissionGroup
	byValue    map[string]*record
	zones      []zone
	calls      []call
	failN      int
	failStatus int
	failMsg    string
	failMethod string
	clientIP   string
	now        func() time.Time
	expiryTake bool
	hideCond   bool
	seq        int
	onCreate   func()
}

func New(t testing.TB) *Server {
	s := &Server{
		t: t, groups: DefaultGroups(), byValue: map[string]*record{},
		clientIP: "192.0.2.10", now: time.Now, expiryTake: true,
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

// URL is the base URL to give cfapi.NewHTTP, in place of cfapi.DefaultBaseURL.
func (s *Server) URL() string { return s.srv.URL + prefix }

// groupID derives a stable fake ID from a group name.
func groupID(name string) string {
	return "pg-" + strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 32
		}
		return '-'
	}, name)
}

// DefaultGroups is every built-in deny name, the Workers Editor role, Workers Scripts Write, Zone
// Read, DNS Write, Workers Routes Write and Access: Apps and Policies Write.
func DefaultGroups() []cfapi.PermissionGroup {
	acct := []string{"com.cloudflare.api.account"}
	zone := []string{"com.cloudflare.api.account.zone"}
	var gs []cfapi.PermissionGroup
	user := []string{cfapi.ScopeUser}
	for _, n := range cfapi.BuiltinDenyNames {
		scopes := acct
		if cfapi.BuiltinUserLevel(n) {
			scopes = user
		}
		gs = append(gs, cfapi.PermissionGroup{ID: groupID(n), Name: n, Scopes: scopes})
	}
	gs = append(gs,
		cfapi.PermissionGroup{ID: groupID(cfapi.GroupWorkersEditor), Name: cfapi.GroupWorkersEditor, Scopes: acct},
		cfapi.PermissionGroup{ID: groupID(cfapi.GroupWorkersScriptsWrite), Name: cfapi.GroupWorkersScriptsWrite, Scopes: acct},
		cfapi.PermissionGroup{ID: groupID(cfapi.GroupZoneRead), Name: cfapi.GroupZoneRead, Scopes: zone},
		cfapi.PermissionGroup{ID: groupID(cfapi.GroupDNSWrite), Name: cfapi.GroupDNSWrite, Scopes: zone},
		cfapi.PermissionGroup{ID: groupID(cfapi.GroupWorkersRoutesWrite), Name: cfapi.GroupWorkersRoutesWrite, Scopes: zone},
		cfapi.PermissionGroup{ID: groupID(cfapi.GroupAccessAppsWrite), Name: cfapi.GroupAccessAppsWrite, Scopes: acct},
	)
	return gs
}

func (s *Server) SetGroups(gs []cfapi.PermissionGroup) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.groups = append([]cfapi.PermissionGroup(nil), gs...)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// AddMinter registers a token that can mint tokens holding any of groups
// (by name) and returns its value. For a user minter, accountID is unused.
func (s *Server) AddMinter(kind cfapi.Kind, accountID string, groups ...string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	r := &record{
		id: fmt.Sprintf("minter-%d", s.seq), value: "cfm-" + randHex(16), minter: true,
		kind: kind, account: accountID, groups: map[string]bool{}, seq: s.seq,
	}
	for _, g := range groups {
		r.groups[g] = true
	}
	s.byValue[r.value] = r
	return r.value
}

// AddZone registers a zone and returns its ID: 32 lower-case hex characters,
// the shape Cloudflare uses and cfscope requires.
func (s *Server) AddZone(accountID, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	z := zone{id: randHex(16), account: accountID, name: name}
	s.zones = append(s.zones, z)
	return z.id
}

// FailNext makes the next n calls answer status, before authentication.
func (s *Server) FailNext(n, status int) { s.FailNextMessage(n, status, "injected failure") }

// FailNextMessage is FailNext with the error message Cloudflare would send.
func (s *Server) FailNextMessage(n, status int, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failN, s.failStatus, s.failMsg, s.failMethod = n, status, msg, ""
}

// FailNextMethod is FailNext counting only calls with this HTTP method;
// other calls pass through untouched.
func (s *Server) FailNextMethod(method string, n, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failN, s.failStatus, s.failMsg, s.failMethod = n, status, "injected failure", method
}

// SetClientIP sets the caller address the fake checks IP filters against.
func (s *Server) SetClientIP(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientIP = ip
}

// SetIPFilter restricts a token (minter or minted, by value) to cidrs.
func (s *Server) SetIPFilter(token string, cidrs ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.byValue[token]
	if r == nil {
		s.t.Fatalf("cffake: SetIPFilter: unknown token")
	}
	f, err := parsePrefixes(cidrs)
	if err != nil {
		s.t.Fatalf("cffake: SetIPFilter: %v", err)
	}
	r.filter = f
}

func (s *Server) SetNow(now func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = now
}

// SetCreateHook runs f after each token is created and before the answer is
// sent, so a test can change the world while a mint is in flight. f runs with
// the fake's lock held: it must not call the fake.
func (s *Server) SetCreateHook(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onCreate = f
}

// SetExpiryUpdate(false) makes PUT succeed but keep expires_on, the way
// Cloudflare might if it ignored the field.
func (s *Server) SetExpiryUpdate(applies bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expiryTake = applies
}

// SetHideCondition(true) leaves condition out of every token it returns, the
// way a response opgate cannot read in full would look to it. The token
// keeps its condition.
func (s *Server) SetHideCondition(hide bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hideCond = hide
}

func parsePrefixes(in []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, c := range in {
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p)
			continue
		}
		a, err := netip.ParseAddr(c)
		if err != nil {
			return nil, fmt.Errorf("bad cidr %q", c)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func (s *Server) expired(r *record) bool {
	return !r.expires.IsZero() && !s.now().Before(r.expires)
}

func (s *Server) groupName(id string) (string, bool) {
	for _, g := range s.groups {
		if g.ID == id {
			return g.Name, true
		}
	}
	return "", false
}

func (s *Server) tokenOut(r *record) cfapi.Token {
	st := "active"
	if s.expired(r) {
		st = "expired"
	}
	return cfapi.Token{ID: r.id, Name: r.name, Status: st, ExpiresOn: r.expires, Policies: clonePolicies(r.policy), IPIn: ipIn(r.cond)}
}

func clonePolicies(in []cfapi.Policy) []cfapi.Policy {
	b, _ := json.Marshal(in)
	var out []cfapi.Policy
	_ = json.Unmarshal(b, &out)
	return out
}

func ipIn(cond json.RawMessage) []string {
	if len(cond) == 0 {
		return nil
	}
	var c map[string]struct {
		In []string `json:"in"`
	}
	if json.Unmarshal(cond, &c) != nil {
		return nil
	}
	for _, k := range []string{"request.ip", "request_ip"} {
		if v, ok := c[k]; ok {
			return v.In
		}
	}
	return nil
}

// Live returns minted tokens that are unexpired and undeleted, without Value.
func (s *Server) Live() []cfapi.Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	var rs []*record
	for _, r := range s.byValue {
		if !r.minter && !r.deleted && !s.expired(r) {
			rs = append(rs, r)
		}
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].seq < rs[j].seq })
	out := make([]cfapi.Token, 0, len(rs))
	for _, r := range rs {
		out = append(out, s.tokenOut(r))
	}
	return out
}

// Can reports whether the live token (by value) holds group (by name) on
// resource. A minter holds its groups everywhere. A minted token holds a group
// where one of its allow policies names the group and the resource: either a
// top-level key mapped to "*", or a key inside a nested object, where a nested
// key ending in ".*" matches any resource with that prefix.
func (s *Server) Can(token, group, resource string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.byValue[token]
	if r == nil || r.deleted || s.expired(r) {
		return false
	}
	if r.minter {
		return r.groups[group]
	}
	for _, p := range r.policy {
		if p.Effect != "allow" || !s.policyHas(p, group) {
			continue
		}
		for k, v := range p.Resources {
			switch val := v.(type) {
			case string:
				if k == resource {
					return true
				}
			case map[string]any:
				for nk := range val {
					if nk == resource || (strings.HasSuffix(nk, ".*") && strings.HasPrefix(resource, strings.TrimSuffix(nk, "*"))) {
						return true
					}
				}
			}
		}
	}
	return false
}

func (s *Server) policyHas(p cfapi.Policy, group string) bool {
	for _, ref := range p.PermissionGroups {
		if n, _ := s.groupName(ref.ID); n == group {
			return true
		}
	}
	return false
}

// Calls counts requests whose method matches and whose path (relative to the
// base URL, with the query string) starts with pathPrefix.
func (s *Server) Calls(method, pathPrefix string) int {
	return len(s.Bearers(method, pathPrefix))
}

// Bearers returns the bearer token of each matching call, in order.
func (s *Server) Bearers(method, pathPrefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, c := range s.calls {
		if c.method == method && strings.HasPrefix(c.path, pathPrefix) {
			out = append(out, c.bearer)
		}
	}
	return out
}

func reply(w http.ResponseWriter, status int, result any, info any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	out := map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": result}
	if info != nil {
		out["result_info"] = info
	}
	_ = json.NewEncoder(w).Encode(out)
}

func fail(w http.ResponseWriter, status, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false, "messages": []any{}, "result": nil,
		"errors": []map[string]any{{"code": code, "message": msg}},
	})
}

func (s *Server) serve(w http.ResponseWriter, req *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := strings.TrimPrefix(req.URL.Path, prefix)
	full := path
	if req.URL.RawQuery != "" {
		full += "?" + req.URL.RawQuery
	}
	bearer := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	s.calls = append(s.calls, call{req.Method, full, bearer})

	if s.failN > 0 && (s.failMethod == "" || s.failMethod == req.Method) {
		s.failN--
		fail(w, s.failStatus, 7003, s.failMsg)
		return
	}
	caller := s.byValue[bearer]
	if caller == nil || caller.deleted {
		fail(w, 401, cfapi.IPRefusedCodes()[0], "Invalid access token") // live Cloudflare shares 9109 between a bad token and an IP refusal
		return
	}
	if len(caller.filter) > 0 && !s.ipAllowed(caller) {
		fail(w, 403, cfapi.IPRefusedCodes()[0], "Cannot use the access token from location: "+s.clientIP)
		return
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(segs) == 1 && segs[0] == "zones" && req.Method == http.MethodGet:
		s.handleZones(w, req, caller)
	case len(segs) >= 2 && segs[0] == "user" && segs[1] == "tokens":
		if caller.kind != cfapi.KindUser {
			fail(w, 403, 10000, "Authentication error")
			return
		}
		s.handleTokens(w, req, caller, segs[2:])
	case len(segs) >= 3 && segs[0] == "accounts" && segs[2] == "tokens":
		if caller.kind != cfapi.KindAccount || caller.account != segs[1] {
			fail(w, 403, 10000, "Authentication error")
			return
		}
		s.handleTokens(w, req, caller, segs[3:])
	default:
		fail(w, 404, 7003, "No route for that URI")
	}
}

func (s *Server) ipAllowed(r *record) bool {
	ip, err := netip.ParseAddr(s.clientIP)
	if err != nil {
		return false
	}
	for _, p := range r.filter {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) handleZones(w http.ResponseWriter, req *http.Request, caller *record) {
	if !s.holds(caller, cfapi.GroupZoneRead) || s.expired(caller) {
		fail(w, 403, 10000, "Authentication error")
		return
	}
	q := req.URL.Query()
	out := []map[string]any{}
	for _, z := range s.zones {
		if z.name == q.Get("name") && z.account == q.Get("account.id") {
			out = append(out, map[string]any{"id": z.id, "name": z.name})
		}
	}
	reply(w, 200, out, nil)
}

// holds reports whether the caller has group by name: a minter outright, a
// minted token through its policies.
func (s *Server) holds(r *record, group string) bool {
	if r.minter {
		return r.groups[group]
	}
	for _, p := range r.policy {
		if s.policyHas(p, group) {
			return true
		}
	}
	return false
}

func (s *Server) heldNames(r *record) map[string]bool {
	if r.minter {
		return r.groups
	}
	out := map[string]bool{}
	for _, p := range r.policy {
		for _, ref := range p.PermissionGroups {
			if n, ok := s.groupName(ref.ID); ok {
				out[n] = true
			}
		}
	}
	return out
}

type specIn struct {
	Name      string          `json:"name"`
	Policies  []cfapi.Policy  `json:"policies"`
	ExpiresOn string          `json:"expires_on"`
	Condition json.RawMessage `json:"condition"`
}

// check validates a create or update body, applying the subset rule.
func (s *Server) check(w http.ResponseWriter, req *http.Request, caller *record) (specIn, time.Time, bool) {
	var in specIn
	if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
		fail(w, 400, 1001, "invalid JSON body")
		return in, time.Time{}, false
	}
	if in.Name == "" || len(in.Name) > 120 {
		fail(w, 400, 1001, "name must be 1 to 120 characters")
		return in, time.Time{}, false
	}
	if len(in.Policies) == 0 {
		fail(w, 400, 1001, "policies are required")
		return in, time.Time{}, false
	}
	var exp time.Time
	if in.ExpiresOn != "" {
		var err error
		if exp, err = time.Parse(time.RFC3339, in.ExpiresOn); err != nil {
			fail(w, 400, 1001, "expires_on must be RFC 3339")
			return in, time.Time{}, false
		}
	}
	held := s.heldNames(caller)
	for _, p := range in.Policies {
		for _, ref := range p.PermissionGroups {
			n, ok := s.groupName(ref.ID)
			if !ok {
				fail(w, 400, 1001, "unknown permission group "+ref.ID)
				return in, time.Time{}, false
			}
			if !held[n] {
				fail(w, 403, 10000, "token cannot grant permission group "+n+" that it does not hold")
				return in, time.Time{}, false
			}
		}
	}
	return in, exp, true
}

func (s *Server) handleTokens(w http.ResponseWriter, req *http.Request, caller *record, rest []string) {
	// Verify is the one call a minted token may make; an expired one reports it.
	if len(rest) == 1 && rest[0] == "verify" && req.Method == http.MethodGet {
		st := "active"
		if s.expired(caller) {
			st = "expired"
		}
		res := map[string]any{"id": caller.id, "status": st}
		if !caller.expires.IsZero() {
			res["expires_on"] = caller.expires.UTC().Format(time.RFC3339)
		}
		reply(w, 200, res, nil)
		return
	}
	if s.expired(caller) {
		fail(w, 401, cfapi.IPRefusedCodes()[0], "Invalid access token") // live Cloudflare shares 9109 between a bad token and an IP refusal
		return
	}
	if !caller.minter {
		fail(w, 403, 10000, "Authentication error")
		return
	}
	owner := string(caller.kind) + ":" + caller.account
	switch {
	case len(rest) == 1 && rest[0] == "permission_groups" && req.Method == http.MethodGet:
		// As Cloudflare's account listing: no user-level groups.
		gs := s.groups
		if caller.kind == cfapi.KindAccount {
			gs = slices.DeleteFunc(slices.Clone(gs), func(g cfapi.PermissionGroup) bool {
				return slices.Equal(g.Scopes, []string{cfapi.ScopeUser})
			})
		}
		reply(w, 200, gs, nil)
	case len(rest) == 0 && req.Method == http.MethodPost:
		in, exp, ok := s.check(w, req, caller)
		if !ok {
			return
		}
		s.seq++
		r := &record{
			id: fmt.Sprintf("tok-%d", s.seq), value: "cft-" + randHex(20), kind: caller.kind, account: caller.account,
			name: in.Name, policy: in.Policies, expires: exp, seq: s.seq, cond: in.Condition,
		}
		if f, err := parsePrefixes(ipIn(in.Condition)); err == nil {
			r.filter = f
		}
		s.byValue[r.value] = r
		if s.onCreate != nil {
			s.onCreate()
		}
		out := s.wire(r)
		out["value"] = r.value
		reply(w, 200, out, nil)
	case len(rest) == 0 && req.Method == http.MethodGet:
		s.list(w, req, owner)
	case len(rest) == 1 && rest[0] != "verify":
		r := s.find(owner, rest[0])
		if r == nil {
			fail(w, 404, 1003, "token not found")
			return
		}
		switch req.Method {
		case http.MethodGet:
			reply(w, 200, s.wire(r), nil)
		case http.MethodPut:
			in, exp, ok := s.check(w, req, caller)
			if !ok {
				return
			}
			r.name, r.policy, r.cond = in.Name, in.Policies, in.Condition
			r.filter, _ = parsePrefixes(ipIn(in.Condition))
			if s.expiryTake {
				r.expires = exp
			}
			reply(w, 200, s.wire(r), nil)
		case http.MethodDelete:
			r.deleted = true
			reply(w, 200, map[string]any{"id": r.id}, nil)
		default:
			fail(w, 405, 7003, "method not allowed")
		}
	default:
		fail(w, 404, 7003, "No route for that URI")
	}
}

func (s *Server) find(owner, id string) *record {
	for _, r := range s.byValue {
		if !r.minter && !r.deleted && r.id == id && string(r.kind)+":"+r.account == owner {
			return r
		}
	}
	return nil
}

func (s *Server) wire(r *record) map[string]any {
	t := s.tokenOut(r)
	out := map[string]any{"id": t.ID, "name": t.Name, "status": t.Status, "policies": t.Policies}
	if !t.ExpiresOn.IsZero() {
		out["expires_on"] = t.ExpiresOn.UTC().Format(time.RFC3339)
	}
	if len(r.cond) > 0 && !s.hideCond {
		out["condition"] = r.cond
	}
	return out
}

func (s *Server) list(w http.ResponseWriter, req *http.Request, owner string) {
	page, perPage := 1, 20
	if v := req.URL.Query().Get("page"); v != "" {
		page, _ = strconv.Atoi(v)
	}
	if v := req.URL.Query().Get("per_page"); v != "" {
		perPage, _ = strconv.Atoi(v)
	}
	if page < 1 || perPage < 5 || perPage > 50 {
		fail(w, 400, 1001, "per_page must be 5 to 50 and page at least 1")
		return
	}
	var rs []*record
	for _, r := range s.byValue {
		if !r.minter && !r.deleted && string(r.kind)+":"+r.account == owner {
			rs = append(rs, r)
		}
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].seq < rs[j].seq })
	total := len(rs)
	lo := (page - 1) * perPage
	if lo > total {
		lo = total
	}
	hi := lo + perPage
	if hi > total {
		hi = total
	}
	out := make([]map[string]any, 0, hi-lo)
	for _, r := range rs[lo:hi] {
		out = append(out, s.wire(r))
	}
	reply(w, 200, out, map[string]any{
		"page": page, "per_page": perPage, "count": len(out),
		"total_count": total, "total_pages": (total + perPage - 1) / perPage,
	})
}
