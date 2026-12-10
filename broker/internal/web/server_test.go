package web

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfscope"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const (
	testRP     = "opgate.example.ts.net"
	testOrigin = "https://" + testRP
	goodNode   = "nodeAllowed1"
	iPhoneUA   = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)"
	vaultID    = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	itemID     = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	itemID2    = "cccccccccccccccccccccccccc"
)

var t0 = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

// softAuth is a software ES256 passkey that builds authData and
// clientDataJSON and signs like a real authenticator.
type softAuth struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	credID []byte
}

func newSoft(t *testing.T) *softAuth {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	return &softAuth{t: t, key: k, credID: id}
}

func (a *softAuth) id() string { return base64.RawURLEncoding.EncodeToString(a.credID) }

func (a *softAuth) spki() []byte {
	b, err := x509.MarshalPKIXPublicKey(&a.key.PublicKey)
	if err != nil {
		a.t.Fatal(err)
	}
	return b
}

func (a *softAuth) authData(attested bool) []byte {
	rp := sha256.Sum256([]byte(testRP))
	ad := append([]byte{}, rp[:]...)
	flags := byte(0x01 | 0x04)
	if attested {
		flags |= 0x40
	}
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, 0)
	if attested {
		ad = append(ad, make([]byte, 16)...)
		ad = binary.BigEndian.AppendUint16(ad, uint16(len(a.credID)))
		ad = append(ad, a.credID...)
		ad = append(ad, 0xa0)
	}
	return ad
}

func clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": testOrigin, "crossOrigin": false})
	return b
}

func (a *softAuth) sign(ad, cd []byte) []byte {
	h := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := a.key.Sign(rand.Reader, d[:], crypto.SHA256)
	if err != nil {
		a.t.Fatal(err)
	}
	return sig
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// finishBody is a webauthn.get result for challenge, as the page posts it.
func (a *softAuth) finishBody(challenge string) map[string]any {
	cd := clientData("webauthn.get", challenge)
	ad := a.authData(false)
	return map[string]any{"id": a.id(), "clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(a.sign(ad, cd)), "prf": nil}
}

// registerBody is a webauthn.create result for challenge.
func (a *softAuth) registerBody(challenge, label string) map[string]any {
	return map[string]any{
		"challenge": challenge, "id": a.id(), "label": label,
		"clientDataJSON":    b64(clientData("webauthn.create", challenge)),
		"authenticatorData": b64(a.authData(true)),
		"publicKey":         b64(a.spki()), "alg": approve.AlgES256,
	}
}

func (a *softAuth) passkey() store.Passkey {
	return store.Passkey{ID: a.id(), Label: "test key", Authenticator: "1Password", PublicKeySPKI: a.spki(), Alg: approve.AlgES256, Created: t0}
}

type applied struct {
	p        approve.Payload
	pk       store.Passkey
	prf      []byte
	platform string
}

type env struct {
	t       *testing.T
	h       http.Handler
	st      *store.Store
	gr      *grants.State
	au      *audit.Log
	clk     *fakeClock
	node    string
	whoErr  error
	codes   map[string]bool
	applied []applied
	applyFn func(approve.Payload) error
	denyFn  func([]string) error
	salt    []byte
}

func testItems() *config.Items {
	return &config.Items{
		Items: map[string]config.Item{
			"deploy-ssh": {Name: "deploy-ssh", Kind: "ssh-group", Label: "Deploy SSH keys", Mode: "window", Default: time.Hour, Max: 4 * time.Hour},
			"vultr": {Name: "vultr", Kind: "op-ref", Label: "Cloud API token", Ref: "op://" + vaultID + "/" + itemID2 + "/credential",
				Mode: "per-use", Default: time.Hour, Max: time.Hour},
			"backup": {Name: "backup", Kind: "ssh-group", Label: "Backup keys", Mode: "window", Default: 2 * time.Hour, Max: 12 * time.Hour},
		},
		Presets: map[string]config.Preset{"ops": {Name: "ops", Label: "Ops", Items: []string{"deploy-ssh", "backup"}}},
	}
}

func newEnv(t *testing.T, extraNodes ...string) *env {
	t.Helper()
	return newEnvWith(t, nil, extraNodes...)
}

// newEnvWith is newEnv with mod applied to the page's Deps before New.
func newEnvWith(t *testing.T, mod func(*Deps), extraNodes ...string) *env {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	au, err := audit.Open(t.TempDir(), 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	clk := &fakeClock{now: t0}
	v, err := approve.NewVerifier(testRP, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, au: au, clk: clk, node: goodNode, codes: map[string]bool{"123456": true}, salt: bytes.Repeat([]byte{7}, 32)}
	e.gr = grants.New(clk, nil)
	cfg := &config.Config{
		AllowedNodes: append([]string{goodNode}, extraNodes...),
		Origins:      []config.Origin{{Origin: testOrigin, RPID: testRP}},
		Tiers:        map[string]config.Tier{"arm": {Default: 10 * time.Hour, Max: 24 * time.Hour}, "open": {Default: 2 * time.Hour, Max: 12 * time.Hour}},
		ReasonMax:    300,
	}
	d := Deps{
		Config: cfg, Items: testItems(), Store: st, Grants: e.gr, Audit: au,
		Challenges: approve.NewChallenges(clk), Verifier: v, PRFSalt: e.salt, Clock: clk,
		WhoIs: func(string) (string, error) { return e.node, e.whoErr },
		Apply: func(_ time.Time, p approve.Payload, pk store.Passkey, prf []byte, platform string) error {
			e.applied = append(e.applied, applied{p, pk, prf, platform})
			if e.applyFn != nil {
				return e.applyFn(p)
			}
			return nil
		},
		Deny: func(ids []string) error {
			if e.denyFn == nil {
				t.Fatal("unexpected Deny call")
			}
			return e.denyFn(ids)
		},
		EnrollCode: func(c string) bool {
			if e.codes[c] {
				delete(e.codes, c)
				return true
			}
			return false
		},
	}
	if mod != nil {
		mod(&d)
	}
	e.h = New(d)
	return e
}

// do sends a request the way the page would: from an allowed node, with the
// configured Origin on POSTs.
func (e *env) do(method, path string, body any, hdr ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, rd)
	r.Host = testRP
	r.RemoteAddr = "100.64.0.9:41000"
	r.Header.Set("User-Agent", iPhoneUA)
	if method == http.MethodPost {
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i] == "Host" {
			r.Host = hdr[i+1]
		} else if hdr[i+1] == "" {
			r.Header.Del(hdr[i])
		} else {
			r.Header.Set(hdr[i], hdr[i+1])
		}
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *env) json(w *httptest.ResponseRecorder, want int, into any) {
	e.t.Helper()
	if w.Code != want {
		e.t.Fatalf("status %d, want %d: %s", w.Code, want, w.Body.String())
	}
	if into != nil {
		if err := json.Unmarshal(w.Body.Bytes(), into); err != nil {
			e.t.Fatalf("decode: %v: %s", err, w.Body.String())
		}
	}
}

func (e *env) addPending(p store.Pending) store.Pending {
	e.t.Helper()
	got, err := e.st.AddPending(p)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

func (e *env) withPasskey() *softAuth {
	e.t.Helper()
	a := newSoft(e.t)
	if err := e.st.AddPasskey(a.passkey()); err != nil {
		e.t.Fatal(err)
	}
	return a
}

type beginResp struct {
	Challenge string   `json:"challenge"`
	Payload   string   `json:"payload"`
	Allow     []string `json:"allow"`
	PRFSalt   string   `json:"prfSalt"`
	Summary   []struct {
		Kind       string `json:"kind"`
		Sensitive  bool   `json:"sensitive"`
		Project    string `json:"project"`
		Ref        string `json:"ref"`
		Display    string `json:"display"`
		Account    string `json:"account"`
		Operation  string `json:"operation"`
		Origin     string `json:"origin"`
		Credential string `json:"credential"`
		SPKI       string `json:"spki"`
	} `json:"summary"`
}

func (e *env) begin(sel any) beginResp {
	e.t.Helper()
	var b beginResp
	e.json(e.do(http.MethodPost, "/api/begin", sel), http.StatusOK, &b)
	return b
}

func ref(item, field string) string { return "op://" + vaultID + "/" + item + "/" + field }

func refPending(project, r, reason string) store.Pending {
	return store.Pending{Kind: store.KindRef, Project: project, Ref: r, Reason: reason}
}

func auditTypes(t *testing.T, l *audit.Log) []string {
	t.Helper()
	ev, err := l.Tail(100)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range ev {
		out = append(out, x.Type)
	}
	return out
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// --- tests ---

func TestNodeAllowlist(t *testing.T) {
	e := newEnv(t)
	e.node = "nodeSomeoneElse"
	for _, p := range []string{"/", "/api/state", "/app.js"} {
		if w := e.do(http.MethodGet, p, nil); w.Code != http.StatusForbidden {
			t.Fatalf("%s from foreign node: %d", p, w.Code)
		}
	}
	if w := e.do(http.MethodPost, "/api/lock", map[string]string{"what": "all"}); w.Code != http.StatusForbidden {
		t.Fatalf("lock from foreign node: %d", w.Code)
	}
	e.node, e.whoErr = "", errors.New("whois failed")
	if w := e.do(http.MethodGet, "/", nil); w.Code != http.StatusForbidden {
		t.Fatalf("whois error: %d", w.Code)
	}
	if !contains(auditTypes(t, e.au), "web-refused") {
		t.Fatal("no web-refused audit event")
	}
	e.node, e.whoErr = goodNode, nil
	if w := e.do(http.MethodGet, "/", nil); w.Code != http.StatusOK {
		t.Fatalf("allowed node: %d", w.Code)
	}
}

func TestEmptyAllowedNodeRejected(t *testing.T) {
	e := newEnv(t, "")
	e.node = ""
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusForbidden, nil)
	e.node = goodNode
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, nil)
}

func TestHostMustMatchRPID(t *testing.T) {
	e := newEnv(t)
	for _, host := range []string{"", "foreign.example", strings.ToUpper(testRP), testRP + ".foreign.example:443"} {
		e.json(e.do(http.MethodGet, "/", nil, "Host", host), http.StatusForbidden, nil)
	}
	e.json(e.do(http.MethodGet, "/", nil, "Host", testRP+":8443"), http.StatusOK, nil)
	for i := 0; i < rateN; i++ {
		e.json(e.do(http.MethodGet, "/app.js", nil, "Host", "foreign.example"), http.StatusForbidden, nil)
	}
	events, err := e.au.Tail(100)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != rateN {
		t.Fatalf("got %d refusal events, want %d", len(events), rateN)
	}
	for _, event := range events {
		if event.Type != "web-refused" || event.Result != "refused" || !strings.Contains(event.Detail, "host does not match RP ID") {
			t.Fatalf("unexpected refusal event: %+v", event)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	want := map[string]string{
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
	}
	check := func(name string, w *httptest.ResponseRecorder) {
		t.Helper()
		for k, v := range want {
			if got := w.Header().Get(k); got != v {
				t.Errorf("%s: %s = %q, want %q", name, k, got, v)
			}
		}
	}
	check("page", e.do(http.MethodGet, "/", nil))
	check("r link", e.do(http.MethodGet, "/r/abc", nil))
	check("state", e.do(http.MethodGet, "/api/state", nil))
	check("js", e.do(http.MethodGet, "/app.js", nil))
	check("404", e.do(http.MethodGet, "/nope", nil))
	check("405", e.do(http.MethodPut, "/api/state", nil))
	e.node = "x"
	check("403", e.do(http.MethodGet, "/", nil))
}

func TestStaticAssets(t *testing.T) {
	e := newEnv(t)
	for path, ct := range map[string]string{
		"/": "text/html", "/app.js": "text/javascript", "/app.css": "text/css",
		"/manifest.webmanifest": "application/manifest+json", "/icon-192.png": "image/png", "/icon-512.png": "image/png",
	} {
		w := e.do(http.MethodGet, path, nil)
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), ct) {
			t.Errorf("%s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	if w := e.do(http.MethodPut, "/", nil); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d", w.Code)
	}
	big := map[string]string{"what": strings.Repeat("x", 70<<10)}
	if w := e.do(http.MethodPost, "/api/lock", big); w.Code != http.StatusRequestEntityTooLarge && w.Code != http.StatusBadRequest {
		t.Errorf("oversized body: %d", w.Code)
	}
}

func TestForeignOriginRejected(t *testing.T) {
	e := newEnv(t)
	e.gr.Apply(grants.Unlock{Arm: time.Hour}, map[string]config.Tier{"arm": {Max: 24 * time.Hour}}, nil)
	if w := e.do(http.MethodPost, "/api/lock", map[string]string{"what": "all"}, "Origin", "https://evil.example"); w.Code != http.StatusForbidden {
		t.Fatalf("foreign origin POST: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/api/lock", map[string]string{"what": "all"}, "Origin", ""); w.Code != http.StatusForbidden {
		t.Fatalf("POST without Origin: %d", w.Code)
	}
	if w := e.do(http.MethodGet, "/api/state", nil, "Origin", "https://evil.example"); w.Code != http.StatusForbidden {
		t.Fatalf("foreign origin GET: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/api/lock", map[string]string{"what": "all"}, "Content-Type", "text/plain"); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST: %d", w.Code)
	}
	if !e.gr.Armed() {
		t.Fatal("a refused request locked anyway")
	}
}

func TestStateNoSecrets(t *testing.T) {
	e := newEnv(t)
	a := e.withPasskey()
	e.addPending(refPending("/home/u/proj", ref(itemID, "password"), "deploy"))
	w := e.do(http.MethodGet, "/api/state", nil)
	e.json(w, http.StatusOK, nil)
	body := w.Body.String()
	forbidden := map[string]string{
		"spki (b64)":         base64.StdEncoding.EncodeToString(a.spki()),
		"spki (b64url)":      b64(a.spki()),
		"PublicKeySPKI key":  "PublicKeySPKI",
		"prf salt (b64url)":  b64(e.salt),
		"prf salt (b64 std)": base64.StdEncoding.EncodeToString(e.salt),
	}
	for name, s := range forbidden {
		if strings.Contains(body, s) {
			t.Errorf("state contains %s", name)
		}
	}
}

func TestApplyUsesStoredPayload(t *testing.T) {
	e := newEnv(t)
	a := e.withPasskey()
	pa := e.addPending(refPending("/p/a", ref(itemID, "password"), "a"))
	pb := e.addPending(refPending("/p/b", ref(itemID, "username"), "b"))
	ba := e.begin(map[string]any{"approve": []string{pa.ID}})
	bb := e.begin(map[string]any{"approve": []string{pb.ID}, "arm": "24h"})

	// The finish body tries to smuggle a different selection and payload.
	body := a.finishBody(ba.Challenge)
	body["approve"] = []string{pb.ID}
	body["arm"] = "24h"
	body["payload"] = bb.Payload
	e.json(e.do(http.MethodPost, "/api/finish", body), http.StatusOK, nil)

	if len(e.applied) != 1 {
		t.Fatalf("applied %d payloads", len(e.applied))
	}
	got := e.applied[0]
	if string(approve.Canonical(got.p)) != ba.Payload {
		t.Fatalf("applied payload differs from the one issued:\n got %s\nwant %s", approve.Canonical(got.p), ba.Payload)
	}
	if got.p.Unlock != nil || len(got.p.Approvals) != 1 || got.p.Approvals[0].Project != "/p/a" {
		t.Fatalf("applied %+v", got.p)
	}
	if got.pk.ID != a.id() || got.platform != "ios" || got.prf != nil {
		t.Fatalf("apply args pk=%q platform=%q prf=%v", got.pk.ID, got.platform, got.prf)
	}
	// The second challenge is untouched and still redeemable on its own.
	e.json(e.do(http.MethodPost, "/api/finish", a.finishBody(bb.Challenge)), http.StatusOK, nil)
	if len(e.applied) != 2 || string(approve.Canonical(e.applied[1].p)) != bb.Payload {
		t.Fatal("second challenge not applied as issued")
	}
	// Replays fail.
	if w := e.do(http.MethodPost, "/api/finish", a.finishBody(ba.Challenge)); w.Code == http.StatusOK {
		t.Fatal("replayed assertion accepted")
	}
}

func TestPRFPassedThrough(t *testing.T) {
	e := newEnv(t)
	a := e.withPasskey()
	b := e.begin(map[string]any{"arm": "10h"})
	if b.PRFSalt != b64(e.salt) {
		t.Fatalf("arm: prfSalt %q", b.PRFSalt)
	}
	body := a.finishBody(b.Challenge)
	prf := bytes.Repeat([]byte{9}, 32)
	body["prf"] = b64(prf)
	e.json(e.do(http.MethodPost, "/api/finish", body), http.StatusOK, nil)
	if !bytes.Equal(e.applied[0].prf, prf) {
		t.Fatalf("prf %x", e.applied[0].prf)
	}
	if e.applied[0].p.Unlock == nil || e.applied[0].p.Unlock.Arm != 10*time.Hour {
		t.Fatalf("unlock %+v", e.applied[0].p.Unlock)
	}
	unverified := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
	if b := e.begin(map[string]any{"approve": []string{unverified.ID}}); b.PRFSalt == "" {
		t.Fatal("no prfSalt for a reference that still needs verification")
	}
	verified := refPending("/q", ref(itemID, "password"), "r")
	verified.VerifiedRef = true
	p := e.addPending(verified)
	if b := e.begin(map[string]any{"approve": []string{p.ID}}); b.PRFSalt != "" {
		t.Fatal("prfSalt sent for a payload that needs no sealed data")
	}
	if b := e.begin(map[string]any{"items": map[string]string{"deploy-ssh": "1h"}}); b.PRFSalt == "" {
		t.Fatal("no prfSalt for a sensitive item unlock")
	}
	// Junk PRF is rejected before anything is consumed.
	b = e.begin(map[string]any{"arm": "1h"})
	body = a.finishBody(b.Challenge)
	body["prf"] = "!!not base64!!"
	if w := e.do(http.MethodPost, "/api/finish", body); w.Code != http.StatusBadRequest {
		t.Fatalf("bad prf: %d", w.Code)
	}
}

func TestVerifyBeforeTake(t *testing.T) {
	e := newEnv(t)
	a := e.withPasskey()
	p := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
	b := e.begin(map[string]any{"approve": []string{p.ID}})

	junk := a.finishBody(b.Challenge)
	junk["signature"] = b64([]byte("not a signature"))
	if w := e.do(http.MethodPost, "/api/finish", junk); w.Code != http.StatusForbidden {
		t.Fatalf("junk signature: %d", w.Code)
	}
	other := newSoft(t) // not registered
	if w := e.do(http.MethodPost, "/api/finish", other.finishBody(b.Challenge)); w.Code != http.StatusForbidden {
		t.Fatalf("unknown passkey: %d", w.Code)
	}
	if len(e.applied) != 0 {
		t.Fatal("applied after a failed assertion")
	}
	// The challenge survived both attempts.
	e.json(e.do(http.MethodPost, "/api/finish", a.finishBody(b.Challenge)), http.StatusOK, nil)
	if len(e.applied) != 1 {
		t.Fatal("valid assertion after junk not applied")
	}
}

func TestBeginUsesServerPending(t *testing.T) {
	e := newEnv(t)
	e.withPasskey()
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"approve": []string{"no-such-id"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown pending id: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{}); w.Code != http.StatusBadRequest {
		t.Fatalf("empty selection: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"approve": []string{"x"}, "project": "/evil"}); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown field accepted: %d", w.Code)
	}
	p := e.addPending(refPending("/p/real", ref(itemID, "password"), "r"))
	act := e.addPending(store.Pending{Kind: store.KindAction, Project: "/p/real", Ref: ref(itemID2, "credential"), Action: "read", Reason: "once", Sensitive: true})
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"approve": []string{p.ID}, "deny": []string{p.ID}}); w.Code != http.StatusBadRequest {
		t.Fatalf("approve and deny of one row: %d", w.Code)
	}
	b := e.begin(map[string]any{"approve": []string{p.ID, act.ID}})
	var c struct {
		Approvals []struct{ Project, Ref string } `json:"approvals"`
		Pending   []string                        `json:"pending"`
		Once      []string                        `json:"once"`
	}
	json.Unmarshal([]byte(b.Payload), &c)
	if len(c.Approvals) != 1 || c.Approvals[0].Project != "/p/real" || c.Approvals[0].Ref != p.Ref {
		t.Fatalf("approvals %+v", c.Approvals)
	}
	if len(c.Pending) != 1 || c.Pending[0] != p.ID || len(c.Once) != 1 || c.Once[0] != act.ID {
		t.Fatalf("pending %v once %v", c.Pending, c.Once)
	}
	// Sensitive lines come first.
	if len(b.Summary) < 2 || !b.Summary[0].Sensitive {
		t.Fatalf("summary order %+v", b.Summary)
	}
	if b.PRFSalt == "" {
		t.Fatal("sensitive one-time grant without prfSalt")
	}
}

func TestDenyAnswersWaiter(t *testing.T) {
	e := newEnv(t)
	p := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
	waiter := make(chan string, 1)
	e.denyFn = func(ids []string) error {
		if !slices.Equal(ids, []string{p.ID}) {
			t.Fatalf("Deny got IDs %v", ids)
		}
		waiter <- "denied"
		close(waiter)
		return e.st.RemovePending(p.ID)
	}
	e.json(e.do(http.MethodPost, "/api/deny", map[string]any{"ids": []string{p.ID}}), http.StatusOK, nil)
	select {
	case word := <-waiter:
		if word != "denied" {
			t.Fatalf("waiter got %q", word)
		}
	default:
		t.Fatal("waiter not answered")
	}
	if len(e.applied) != 0 || len(e.st.Pending()) != 0 {
		t.Fatal("denial should remove the pending row without calling Apply")
	}
	checkDenyAudit(t, e.au, "ok", []string{p.ID}, 0)
}

func checkDenyAudit(t *testing.T, log *audit.Log, result string, ids []string, omitted int) {
	t.Helper()
	events, err := log.Tail(1)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		t.Fatal(err)
	}
	detail := "ids: " + string(encoded)
	if result == "failed" {
		detail += fmt.Sprintf("; omitted/invalid: %d", omitted)
	}
	if len(events) != 1 || events[0].Type != "web-deny" || events[0].Result != result || events[0].Detail != detail {
		t.Fatalf("unexpected deny audit: %+v", events)
	}
}

func TestDenyRejectsInvalidRequests(t *testing.T) {
	e := newEnv(t)
	p := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
	for _, tc := range []struct {
		name    string
		ids     []string
		logged  []string
		omitted int
	}{
		{"unknown ID", []string{p.ID, "unknown"}, []string{p.ID, "unknown"}, 1},
		{"duplicate ID", []string{p.ID, p.ID}, []string{p.ID, p.ID}, 1},
		{"empty list", []string{}, nil, 0},
		{"too many IDs", make([]string, 51), make([]string, 50), 51},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.json(e.do(http.MethodPost, "/api/deny", map[string]any{"ids": tc.ids}), http.StatusBadRequest, nil)
			checkDenyAudit(t, e.au, "failed", tc.logged, tc.omitted)
		})
	}
	e.json(e.do(http.MethodPost, "/api/deny", map[string]any{"ids": []string{p.ID}, "extra": true}), http.StatusBadRequest, nil)
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"trailing value", `{"ids":["` + p.ID + `"]} {}`, http.StatusBadRequest},
		{"oversized body", `{"ids":["` + p.ID + `"]}` + strings.Repeat(" ", maxBody), http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, testOrigin+"/api/deny", strings.NewReader(tc.body))
			r.Header.Set("Origin", testOrigin)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			e.h.ServeHTTP(w, r)
			e.json(w, tc.want, nil)
		})
	}
}

func TestDenyHookError(t *testing.T) {
	e := newEnv(t)
	p := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
	e.denyFn = func([]string) error { return errors.New("could not deny request") }
	var body map[string]string
	e.json(e.do(http.MethodPost, "/api/deny", map[string]any{"ids": []string{p.ID}}), http.StatusInternalServerError, &body)
	if body["error"] != "could not deny request" {
		t.Fatalf("unexpected error: %v", body)
	}
	checkDenyAudit(t, e.au, "failed", []string{p.ID}, 0)
}

func TestFailedDenyAuditBounds(t *testing.T) {
	e := newEnv(t)
	long := "a" + strings.Repeat("é", 700)
	ids := []any{long, 42, nil}
	for range 50 {
		ids = append(ids, "unknown")
	}
	e.json(e.do(http.MethodPost, "/api/deny", map[string]any{"ids": ids[:3]}), http.StatusBadRequest, nil)
	prefix := "a" + strings.Repeat("é", 31)
	checkDenyAudit(t, e.au, "failed", []string{prefix}, 3)
	samples := []string{prefix}
	for range 47 {
		samples = append(samples, "unknown")
	}
	e.json(e.do(http.MethodPost, "/api/deny", map[string]any{"ids": ids}), http.StatusBadRequest, nil)
	checkDenyAudit(t, e.au, "failed", samples, 53)
}

func TestStrictRoutesRejectDuplicateMembers(t *testing.T) {
	e := newEnv(t)
	denyCalls := 0
	e.denyFn = func([]string) error {
		denyCalls++
		return nil
	}
	p := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
	ids, err := json.Marshal([]string{p.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{`"ids"`, `"IDS"`, `"\u0069ds"`} {
		body := fmt.Sprintf(`{"ids":["stale"],%s:%s}`, member, ids)
		e.json(e.do(http.MethodPost, "/api/deny", json.RawMessage(body)), http.StatusBadRequest, nil)
		events, err := e.au.Tail(1)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 || events[0].Type != "web-deny" || events[0].Result != "failed" ||
			events[0].Detail != "ids: null; omitted/invalid: count unavailable" {
			t.Fatalf("duplicate member %s: unexpected deny audit: %+v", member, events)
		}
	}
	if denyCalls != 0 {
		t.Fatalf("duplicate members called Deny %d times", denyCalls)
	}
	for _, body := range []string{
		`{"arm":"2h","arm":"1h"}`,
		`{"arm":"2h","ARM":"1h"}`,
		`{"open":{"duration":"2h","Duration":"1h","sets":["shared"]}}`,
		`{"items":{"backup":"2h","backup":"1h"}}`,
		`{"items":{"backup":"2h","bacKup":"1h"}}`,
	} {
		e.json(e.do(http.MethodPost, "/api/begin", json.RawMessage(body)), http.StatusBadRequest, nil)
	}
	e.begin(json.RawMessage(`{"items":{"backup":"1h","deploy-ssh":"2h"}}`))
}

func TestPendingDecisionsAreSerialized(t *testing.T) {
	for _, tc := range []struct {
		name   string
		first  string
		second string
		want   int
		calls  int32
	}{
		{"deny and deny", "/api/deny", "/api/deny", http.StatusBadRequest, 1},
		{"deny before finish", "/api/deny", "/api/finish", http.StatusInternalServerError, 2},
		{"finish before deny", "/api/finish", "/api/deny", http.StatusBadRequest, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			a := e.withPasskey()
			p := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
			b := e.begin(map[string]any{"approve": []string{p.ID}})
			bodies := map[string]any{
				"/api/deny":   map[string]any{"ids": []string{p.ID}},
				"/api/finish": a.finishBody(b.Challenge),
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var calls, decisions atomic.Int32
			resolve := func(ids []string) error {
				mu := e.h.(*server).decisionMu
				if mu.TryLock() {
					mu.Unlock()
					t.Error("decision hook ran without the decision mutex")
				}
				if calls.Add(1) == 1 {
					close(entered)
					<-release
				}
				if !slices.Equal(ids, []string{p.ID}) {
					return fmt.Errorf("unexpected pending IDs: %v", ids)
				}
				pending := e.st.Pending()
				if !slices.ContainsFunc(pending, func(row store.Pending) bool { return row.ID == p.ID }) {
					return errors.New("already resolved")
				}
				if err := e.st.RemovePending(p.ID); err != nil {
					return err
				}
				decisions.Add(1)
				return nil
			}
			e.denyFn = resolve
			e.applyFn = func(p approve.Payload) error { return resolve(p.Pending) }

			first, second := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
			go func() { first <- e.do(http.MethodPost, tc.first, bodies[tc.first]) }()
			select {
			case <-entered:
			case w := <-first:
				t.Fatalf("first request did not enter its hook: %d %s", w.Code, w.Body)
			}
			started := make(chan struct{})
			go func() {
				close(started)
				second <- e.do(http.MethodPost, tc.second, bodies[tc.second])
			}()
			<-started
			close(release)
			e.json(<-first, http.StatusOK, nil)
			e.json(<-second, tc.want, nil)
			if calls.Load() != tc.calls || decisions.Load() != 1 || len(e.st.Pending()) != 0 {
				t.Fatalf("calls=%d, decisions=%d, pending=%v", calls.Load(), decisions.Load(), e.st.Pending())
			}
		})
	}
}

func TestBeginRejectsDeny(t *testing.T) {
	e := newEnv(t)
	p := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
	e.json(e.do(http.MethodPost, "/api/begin", map[string]any{"arm": "1h", "deny": []string{p.ID}}), http.StatusBadRequest, nil)
}

func TestLockNeedsNoPasskey(t *testing.T) {
	e := newEnv(t)
	tiers := map[string]config.Tier{"arm": {Max: 24 * time.Hour}, "open": {Max: 12 * time.Hour}}
	if err := e.gr.Apply(grants.Unlock{Arm: time.Hour, Open: time.Hour, OpenSets: []string{"shared"}, Items: map[string]time.Duration{"deploy-ssh": time.Hour}}, tiers, testItems().Items); err != nil {
		t.Fatal(err)
	}
	e.json(e.do(http.MethodPost, "/api/lock", map[string]string{"kind": "tier", "what": "arm"}), http.StatusOK, nil)
	if e.gr.Armed() || !e.gr.OpenFor("", "shared") {
		t.Fatal("lock arm")
	}
	e.json(e.do(http.MethodPost, "/api/lock", map[string]string{"kind": "item", "what": "deploy-ssh"}), http.StatusOK, nil)
	if e.gr.ItemUnlocked("deploy-ssh") {
		t.Fatal("lock item")
	}
	if w := e.do(http.MethodPost, "/api/lock", map[string]string{"what": "no-such"}); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown lock target: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/api/lock", map[string]string{"kind": "item", "what": "all"}); w.Code != http.StatusBadRequest || !e.gr.OpenFor("", "shared") {
		t.Fatal("item 'all' was treated as a global lock")
	}
	e.json(e.do(http.MethodPost, "/api/lock", map[string]string{"kind": "all"}), http.StatusOK, nil)
	if e.gr.OpenFor("", "shared") {
		t.Fatal("lock all")
	}
	if len(e.applied) != 0 {
		t.Fatal("lock went through Apply")
	}
	if !contains(auditTypes(t, e.au), "web-lock") {
		t.Fatal("no web-lock audit event")
	}
}

type stateResp struct {
	RPID    string `json:"rpId"`
	Enroll  bool   `json:"enroll"`
	Pending []struct {
		ID        string `json:"id"`
		Project   string `json:"project"`
		Ref       string `json:"ref"`
		Display   string `json:"display"`
		Reason    string `json:"reason"`
		Sensitive bool   `json:"sensitive"`
		Selected  bool   `json:"selected"`
		Truncated bool   `json:"truncated"`
	} `json:"pending"`
	Unlock struct {
		Arm struct {
			Chips []struct {
				Label   string `json:"label"`
				Value   string `json:"value"`
				Default bool   `json:"default"`
			} `json:"chips"`
		} `json:"arm"`
		Items []struct {
			Name  string `json:"name"`
			Chips []struct {
				Label   string `json:"label"`
				Value   string `json:"value"`
				Default bool   `json:"default"`
			} `json:"chips"`
		} `json:"items"`
	} `json:"unlock"`
}

func (e *env) state(path string) (stateResp, string) {
	e.t.Helper()
	w := e.do(http.MethodGet, path, nil)
	var s stateResp
	e.json(w, http.StatusOK, &s)
	return s, w.Body.String()
}

func TestChipsInState(t *testing.T) {
	e := newEnv(t)
	s, _ := e.state("/api/state")
	var found bool
	for _, it := range s.Unlock.Items {
		if it.Name == "vultr" {
			t.Fatal("per-use item offered as a window unlock")
		}
		if it.Name != "deploy-ssh" {
			continue
		}
		found = true
		var labels []string
		def := ""
		for _, c := range it.Chips {
			labels = append(labels, c.Label)
			if c.Default {
				def = c.Value
			}
		}
		if got := strings.Join(labels, ","); got != "30m,1h,2h,4h" {
			t.Fatalf("chips %s", got)
		}
		if def != "1h" {
			t.Fatalf("default chip %q", def)
		}
	}
	if !found {
		t.Fatal("deploy-ssh missing")
	}
	// Arm: default 10h, max 24h -> the steps plus the default.
	var arm []string
	for _, c := range s.Unlock.Arm.Chips {
		arm = append(arm, c.Label)
	}
	if got := strings.Join(arm, ","); got != "30m,1h,2h,4h,8h,10h,12h,24h" {
		t.Fatalf("arm chips %s", got)
	}
}

func TestNamesFromCacheWhileLocked(t *testing.T) {
	e := newEnv(t)
	if err := e.st.SetNames(store.NameCache{
		Vaults: map[string]string{vaultID: "Shared Infra"},
		Items:  map[string]string{vaultID + "/" + itemID + "/password": "Database / password"},
	}); err != nil {
		t.Fatal(err)
	}
	known := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
	unknown := e.addPending(refPending("/p", ref(itemID2, "password"), "r"))
	s, _ := e.state("/api/state")
	got := map[string]string{}
	for _, p := range s.Pending {
		got[p.ID] = p.Display
	}
	if got[known.ID] != "Shared Infra / Database / password" {
		t.Fatalf("known: %q", got[known.ID])
	}
	if got[unknown.ID] != "name not resolved" {
		t.Fatalf("unknown: %q", got[unknown.ID])
	}
}

func TestRTLinkTicksOnlyThatRow(t *testing.T) {
	e := newEnv(t)
	a := e.addPending(refPending("/p", ref(itemID, "password"), "r"))
	e.addPending(refPending("/p", ref(itemID, "username"), "r"))
	e.addPending(refPending("/q", ref(itemID2, "password"), "r"))
	s, body := e.state("/api/state?r=" + a.ID)
	n := 0
	for _, p := range s.Pending {
		if p.Selected {
			n++
			if p.ID != a.ID {
				t.Fatalf("wrong row selected %s", p.ID)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d rows selected", n)
	}
	var raw struct{ Unlock json.RawMessage }
	json.Unmarshal([]byte(body), &raw)
	if bytes.Contains(raw.Unlock, []byte(`"selected"`)) {
		t.Fatal("unlock section carries a selection")
	}
	s, _ = e.state("/api/state?r=unknown")
	for _, p := range s.Pending {
		if p.Selected {
			t.Fatal("unknown /r id selected a row")
		}
	}
	s, _ = e.state("/api/state")
	for _, p := range s.Pending {
		if p.Selected {
			t.Fatal("row selected without a link")
		}
	}
}

func TestSensitiveFirstAndHiddenCharsVisible(t *testing.T) {
	e := newEnv(t)
	e.withPasskey()
	plain := e.addPending(refPending("/p", ref(itemID, "password"), "plain"))
	spoof := refPending("/p​", ref(itemID, "user‮gnp.exe"), "looks fine⁦ really")
	spoof.Sensitive = true
	sp := e.addPending(spoof)
	s, body := e.state("/api/state")
	if len(s.Pending) != 2 || s.Pending[0].ID != sp.ID {
		t.Fatal("sensitive row not first")
	}
	for _, raw := range []string{"‮", "​", "⁦"} {
		if strings.Contains(body, raw) {
			t.Fatalf("state contains raw %U", []rune(raw)[0])
		}
	}
	if !strings.Contains(s.Pending[0].Ref, "⟦U+202E⟧") || !strings.Contains(s.Pending[0].Project, "⟦U+200B⟧") || !strings.Contains(s.Pending[0].Reason, "⟦U+2066⟧") {
		t.Fatalf("state row %+v", s.Pending[0])
	}
	b := e.begin(map[string]any{"approve": []string{plain.ID, sp.ID}})
	joined := ""
	for _, l := range b.Summary {
		joined += l.Project + l.Ref + l.Display + "\n"
	}
	if strings.ContainsAny(joined, "‮​⁦") {
		t.Fatalf("summary contains raw format characters: %q", joined)
	}
	if !strings.Contains(joined, "⟦U+202E⟧") || !strings.Contains(joined, "⟦U+200B⟧") {
		t.Fatalf("summary does not mark hidden characters: %q", joined)
	}
	if !b.Summary[0].Sensitive {
		t.Fatal("summary: sensitive not first")
	}
}

func TestStructuredSummaryKeepsRefVisible(t *testing.T) {
	e := newEnv(t)
	r := ref(itemID, "password")
	if err := e.st.SetNames(store.NameCache{Items: map[string]string{vaultID + "/" + itemID: strings.Repeat("é", 1000)}}); err != nil {
		t.Fatal(err)
	}
	p := e.addPending(refPending(strings.Repeat("\u200b", 60)+"x", r, "reason"))
	b := e.begin(map[string]any{"approve": []string{p.ID}})
	if len(b.Summary) != 1 {
		t.Fatalf("summary: %+v", b.Summary)
	}
	l := b.Summary[0]
	if l.Project != "⟦60× U+200B⟧x" || l.Ref != r {
		t.Fatalf("summary: %+v", l)
	}
	if utf8.RuneCountInString(l.Display) != 120 || !strings.HasSuffix(l.Display, "…") {
		t.Fatalf("display: %q", l.Display)
	}
	s, _ := e.state("/api/state")
	if len(s.Pending) != 1 || s.Pending[0].Project != l.Project || s.Pending[0].Ref != l.Ref || s.Pending[0].Display != l.Display {
		t.Fatalf("pending: %+v", s.Pending)
	}
}

func TestSummaryPreservesMixedHiddenRuns(t *testing.T) {
	e := newEnv(t)
	project := "a\u200b\u202e\ufe0f\u034fb"
	p := e.addPending(refPending(project, ref(itemID, "password"), "reason"))
	q := e.addPending(refPending("a⟦U+200B⟧b", ref(itemID, "password"), "reason"))
	b := e.begin(map[string]any{"approve": []string{p.ID, q.ID}})
	if got := b.Summary[0].Project; got != "a⟦U+200B⟧⟦U+202E⟧⟦U+FE0F⟧⟦U+034F⟧b" {
		t.Fatalf("mixed run: %q", got)
	}
	if got := b.Summary[1].Project; got != "a⟦U+27E6⟧U+200B⟦U+27E7⟧b" {
		t.Fatalf("literal marker: %q", got)
	}
}

func TestLongRefSummariesRemainDistinct(t *testing.T) {
	e := newEnv(t)
	base := ref(itemID, "")
	common := base + strings.Repeat("a", 250-len(base))
	p := e.addPending(refPending("/p", common+"first", "reason"))
	q := e.addPending(refPending("/p", common+"second", "reason"))
	b := e.begin(map[string]any{"approve": []string{p.ID, q.ID}})
	if len(b.Summary) != 2 || b.Summary[0].Ref != p.Ref || b.Summary[1].Ref != q.Ref {
		t.Fatalf("summary did not preserve both refs: %+v", b.Summary)
	}
}

func TestLongestAcceptedProjectKeyDisplays(t *testing.T) {
	key := "remote:" + strings.Repeat("r", 32) + ":/" + strings.Repeat("p", rpc.ProjectLabelMax-1)
	if _, cut := refText(key, "", ""); cut != "" {
		t.Fatalf("a %d-rune remote project key is cut on the page", len(key))
	}
}

func TestBeginRejectsSignedFieldsOverRenderedCap(t *testing.T) {
	for _, tc := range []struct {
		field   string
		project string
		ref     string
		cap     int
	}{
		// Each "a\u200b" pair renders as 9 runes ("a⟦U+200B⟧").
		{"project", strings.Repeat("a\u200b", projectMax/9+1), ref(itemID, "password"), projectMax},
		{"ref", "/p", ref(itemID, strings.Repeat("a\u200b", 30)), refMax},
	} {
		t.Run(tc.field, func(t *testing.T) {
			e := newEnv(t)
			p := e.addPending(refPending(tc.project, tc.ref, "reason"))
			var body map[string]string
			e.json(e.do(http.MethodPost, "/api/begin", map[string]any{"approve": []string{p.ID}}), http.StatusBadRequest, &body)
			if body["error"] != "cannot display "+tc.field || body["challenge"] != "" {
				t.Fatalf("begin response: %v", body)
			}
			s, _ := e.state("/api/state?r=" + p.ID)
			if len(s.Pending) != 1 || !s.Pending[0].Truncated || s.Pending[0].Selected {
				t.Fatalf("pending: %+v", s.Pending)
			}
			cut := s.Pending[0].Ref
			if tc.field == "project" {
				cut = s.Pending[0].Project
			}
			if utf8.RuneCountInString(cut) > tc.cap || !strings.HasSuffix(cut, "…") || strings.Count(cut, "⟦") != strings.Count(cut, "⟧") {
				t.Fatalf("bad state preview for %s: %q", tc.field, cut)
			}
		})
	}
}

func TestReasonTruncated(t *testing.T) {
	e := newEnv(t)
	e.addPending(refPending("/p", ref(itemID, "password"), strings.Repeat("é", 400)))
	s, _ := e.state("/api/state")
	r := s.Pending[0].Reason
	if !strings.HasPrefix(r, strings.Repeat("é", 300)) || strings.Contains(r, strings.Repeat("é", 301)) || !strings.Contains(r, "100 more") {
		t.Fatalf("reason %q", r)
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t)
	e.withPasskey()
	for i := 0; i < beginN; i++ {
		e.begin(map[string]any{"arm": "1h"})
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"arm": "1h"}); w.Code != http.StatusTooManyRequests {
		t.Fatalf("begin past the limit: %d", w.Code)
	}
	e.clk.Advance(61 * time.Second)
	e.begin(map[string]any{"arm": "1h"})

	for i := 0; i < 10; i++ {
		e.json(e.do(http.MethodPost, "/api/register/begin", map[string]any{}), http.StatusOK, nil)
	}
	if w := e.do(http.MethodPost, "/api/register/begin", map[string]any{}); w.Code != http.StatusTooManyRequests {
		t.Fatalf("11th register/begin: %d", w.Code)
	}
}

func TestCustomDurationGuard(t *testing.T) {
	e := newEnv(t)
	e.withPasskey()
	// Stay under the begin rate limit: one request per simulated minute.
	h := e.h
	e.h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.clk.Advance(time.Minute)
		h.ServeHTTP(w, r)
	})
	for _, bad := range []string{"inf", "Inf", "+Inf", "nan", "NaN", "infh", "0", "0m", "-1h", "5h", "1e9", "0x10", "", " 2h", "4.0001h"} {
		if w := e.do(http.MethodPost, "/api/begin", map[string]any{"items": map[string]string{"deploy-ssh": bad}}); w.Code != http.StatusBadRequest {
			t.Errorf("item duration %q: %d", bad, w.Code)
		}
	}
	for _, bad := range []string{"inf", "nan", "25h", "2d"} {
		if w := e.do(http.MethodPost, "/api/begin", map[string]any{"arm": bad}); w.Code != http.StatusBadRequest {
			t.Errorf("arm duration %q: %d", bad, w.Code)
		}
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"items": map[string]string{"vultr": "30m"}}); w.Code != http.StatusBadRequest {
		t.Errorf("per-use window unlock: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"open": map[string]any{"duration": "1h", "sets": []string{"sensitive"}}}); w.Code != http.StatusBadRequest {
		t.Errorf("open set sensitive: %d", w.Code)
	}
	b := e.begin(map[string]any{"items": map[string]string{"deploy-ssh": "90m"}, "preset": map[string]string{"name": "ops", "duration": "4h"}})
	var c struct {
		Unlock struct {
			ItemsNS map[string]int64 `json:"items_ns"`
		} `json:"unlock"`
	}
	json.Unmarshal([]byte(b.Payload), &c)
	if got := time.Duration(c.Unlock.ItemsNS["backup"]); got != 4*time.Hour {
		t.Fatalf("preset backup %v", got)
	}
	// The explicit item choice wins over the preset's duration.
	if got := time.Duration(c.Unlock.ItemsNS["deploy-ssh"]); got != 90*time.Minute {
		t.Fatalf("deploy-ssh %v", got)
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"preset": map[string]string{"name": "ops", "duration": "8h"}}); w.Code != http.StatusBadRequest {
		t.Errorf("preset beyond one item's max: %d", w.Code)
	}
}

func TestFirstPasskeyNeedsEnrollCode(t *testing.T) {
	e := newEnv(t)
	s, _ := e.state("/api/state")
	if !s.Enroll || s.RPID != testRP {
		t.Fatalf("enroll %v rpId %q", s.Enroll, s.RPID)
	}
	if w := e.do(http.MethodPost, "/api/register/begin", map[string]any{}); w.Code != http.StatusForbidden {
		t.Fatalf("no code: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/api/register/begin", map[string]any{"enrollCode": "000000"}); w.Code != http.StatusForbidden {
		t.Fatalf("wrong code: %d", w.Code)
	}
	var rb struct {
		Challenge string `json:"challenge"`
		UserID    string `json:"userId"`
	}
	e.json(e.do(http.MethodPost, "/api/register/begin", map[string]any{"enrollCode": "123456"}), http.StatusOK, &rb)
	if rb.UserID == "" {
		t.Fatal("no user id")
	}
	// The code is single use.
	if w := e.do(http.MethodPost, "/api/register/begin", map[string]any{"enrollCode": "123456"}); w.Code != http.StatusForbidden {
		t.Fatalf("reused code: %d", w.Code)
	}
	a := newSoft(t)
	// A registration for a different challenge fails without consuming ours.
	bad := a.registerBody(rb.Challenge, "phone")
	bad["clientDataJSON"] = b64(clientData("webauthn.create", "other"))
	if w := e.do(http.MethodPost, "/api/register/finish", bad); w.Code == http.StatusOK {
		t.Fatal("mismatched challenge registered")
	}
	var rf struct {
		Registered bool `json:"registered"`
	}
	e.json(e.do(http.MethodPost, "/api/register/finish", a.registerBody(rb.Challenge, "phone")), http.StatusOK, &rf)
	pks := e.st.Passkeys()
	if !rf.Registered || len(pks) != 1 || pks[0].ID != a.id() || pks[0].Label != "phone" {
		t.Fatalf("registered %v passkeys %+v", rf.Registered, pks)
	}
	if !contains(auditTypes(t, e.au), "passkey-enroll") {
		t.Fatal("no passkey-enroll audit event")
	}
	// The challenge cannot be reused for a second key.
	b := newSoft(t)
	if w := e.do(http.MethodPost, "/api/register/finish", b.registerBody(rb.Challenge, "x")); w.Code == http.StatusOK {
		t.Fatal("registration challenge reused")
	}
	if len(e.st.Passkeys()) != 1 {
		t.Fatal("second key stored")
	}
	// With a passkey present the code path is refused even with a fresh code.
	e.codes["654321"] = true
	var rb2 struct {
		Challenge string `json:"challenge"`
	}
	e.json(e.do(http.MethodPost, "/api/register/begin", map[string]any{"enrollCode": "654321"}), http.StatusOK, &rb2)
	var rf2 struct {
		Registered bool `json:"registered"`
		Held       bool `json:"held"`
	}
	e.json(e.do(http.MethodPost, "/api/register/finish", b.registerBody(rb2.Challenge, "x")), http.StatusOK, &rf2)
	if rf2.Registered || !rf2.Held || len(e.st.Passkeys()) != 1 {
		t.Fatalf("code bypassed add-passkey approval: %+v", rf2)
	}
	if !e.codes["654321"] {
		t.Fatal("enrolment code consumed while passkeys exist")
	}
}

func TestRegistrationRejectsOversizedCredentialID(t *testing.T) {
	for _, mode := range []string{"first passkey", "additional passkey"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t)
			begin := map[string]string{"enrollCode": "123456"}
			if mode == "additional passkey" {
				e.withPasskey()
				begin = map[string]string{}
			}
			before := len(e.st.Passkeys())
			var rb struct {
				Challenge string `json:"challenge"`
			}
			e.json(e.do(http.MethodPost, "/api/register/begin", begin), http.StatusOK, &rb)
			key := newSoft(t)
			key.credID = bytes.Repeat([]byte{0xff}, 256)
			var failure map[string]string
			e.json(e.do(http.MethodPost, "/api/register/finish", key.registerBody(rb.Challenge, "phone")), http.StatusBadRequest, &failure)
			if failure["error"] != "credential ID exceeds 255 bytes" {
				t.Fatalf("registration error: %v", failure)
			}
			if len(e.st.Passkeys()) != before {
				t.Fatal("oversized credential was stored")
			}
			e.json(e.do(http.MethodPost, "/api/begin", map[string]string{"addPasskey": rb.Challenge}), http.StatusBadRequest, nil)
			key.credID = key.credID[:255]
			e.json(e.do(http.MethodPost, "/api/register/finish", key.registerBody(rb.Challenge, "phone")), http.StatusOK, nil)
		})
	}
}

func TestAddAndRemovePasskeyWithLongCredentialID(t *testing.T) {
	e := newEnv(t)
	old := e.withPasskey()
	key := newSoft(t)
	key.credID = bytes.Repeat([]byte{0xfb, 0xff, 0xfe}, 85)
	var rb struct {
		Challenge string `json:"challenge"`
	}
	e.json(e.do(http.MethodPost, "/api/register/begin", map[string]string{}), http.StatusOK, &rb)
	var registration struct {
		Held         bool   `json:"held"`
		Registration string `json:"registration"`
	}
	e.json(e.do(http.MethodPost, "/api/register/finish", key.registerBody(rb.Challenge, "long key")), http.StatusOK, &registration)
	if !registration.Held || registration.Registration != rb.Challenge || len(e.st.Passkeys()) != 1 {
		t.Fatalf("registration %+v did not hold the new passkey", registration)
	}
	checkSummary := func(b beginResp, kind, spki string) {
		t.Helper()
		if len(b.Summary) != 1 {
			t.Fatalf("%s summary: %+v", kind, b.Summary)
		}
		l := b.Summary[0]
		if l.Kind != kind || !l.Sensitive || l.Credential != key.id() || l.SPKI != spki || l.Ref != "" {
			t.Fatalf("%s summary: %+v", kind, l)
		}
	}
	add := e.begin(map[string]string{"addPasskey": registration.Registration})
	sum := sha256.Sum256(key.spki())
	checkSummary(add, "Add passkey", hex.EncodeToString(sum[:]))
	e.json(e.do(http.MethodPost, "/api/finish", old.finishBody(add.Challenge)), http.StatusOK, nil)
	if pks := e.st.Passkeys(); len(pks) != 2 || pks[1].ID != key.id() || !bytes.Equal(pks[1].PublicKeySPKI, key.spki()) {
		t.Fatalf("addition did not store the expected key: %+v", pks)
	}

	e.applyFn = func(p approve.Payload) error {
		if p.Action != "admin" || p.Admin != "remove-passkey "+key.id() {
			t.Fatalf("unexpected remove payload: %+v", p)
		}
		return e.st.RemovePasskey(key.id())
	}
	remove := e.begin(map[string]string{"removePasskey": key.id()})
	checkSummary(remove, "Remove passkey", "")
	e.json(e.do(http.MethodPost, "/api/finish", old.finishBody(remove.Challenge)), http.StatusOK, nil)
	if pks := e.st.Passkeys(); len(pks) != 1 || pks[0].ID != old.id() || len(e.applied) != 1 {
		t.Fatalf("removal did not leave only the original key: %+v", pks)
	}
}

func TestAddPasskeyNeedsExistingApproval(t *testing.T) {
	e := newEnv(t)
	old := e.withPasskey()
	var rb struct {
		Challenge string `json:"challenge"`
	}
	e.json(e.do(http.MethodPost, "/api/register/begin", map[string]any{}), http.StatusOK, &rb)
	nw := newSoft(t)
	var rf struct {
		Held       bool `json:"held"`
		Registered bool `json:"registered"`
	}
	e.json(e.do(http.MethodPost, "/api/register/finish", nw.registerBody(rb.Challenge, "mac")), http.StatusOK, &rf)
	if !rf.Held || rf.Registered || len(e.st.Passkeys()) != 1 {
		t.Fatalf("held %v registered %v", rf.Held, rf.Registered)
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"addPasskey": "no-such-registration"}); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown held registration: %d", w.Code)
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"addPasskey": rb.Challenge, "arm": "1h"}); w.Code != http.StatusBadRequest {
		t.Fatalf("add-passkey combined with an unlock: %d", w.Code)
	}
	b := e.begin(map[string]any{"addPasskey": rb.Challenge})
	sum := sha256.Sum256(nw.spki())
	var c struct {
		Action     string `json:"action"`
		NewPasskey struct {
			ID         string `json:"id"`
			SPKISHA256 string `json:"spki_sha256"`
		} `json:"new_passkey"`
	}
	json.Unmarshal([]byte(b.Payload), &c)
	if c.Action != "add-passkey" || c.NewPasskey.ID != nw.id() || c.NewPasskey.SPKISHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("payload %s", b.Payload)
	}
	// The new key cannot approve its own addition.
	if w := e.do(http.MethodPost, "/api/finish", nw.finishBody(b.Challenge)); w.Code != http.StatusForbidden {
		t.Fatalf("self-approval: %d", w.Code)
	}
	if len(e.st.Passkeys()) != 1 {
		t.Fatal("stored without an existing passkey's approval")
	}
	e.json(e.do(http.MethodPost, "/api/finish", old.finishBody(b.Challenge)), http.StatusOK, nil)
	pks := e.st.Passkeys()
	if len(pks) != 2 || pks[1].ID != nw.id() || !bytes.Equal(pks[1].PublicKeySPKI, nw.spki()) || pks[1].Label != "mac" {
		t.Fatalf("passkeys %+v", pks)
	}
	if !contains(auditTypes(t, e.au), "passkey-add") {
		t.Fatal("no passkey-add audit event")
	}
	// The held registration is gone.
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"addPasskey": rb.Challenge}); w.Code != http.StatusBadRequest {
		t.Fatalf("held registration reusable: %d", w.Code)
	}
}

func TestHeldRegistrationExpires(t *testing.T) {
	e := newEnv(t)
	e.withPasskey()
	var rb struct {
		Challenge string `json:"challenge"`
	}
	e.json(e.do(http.MethodPost, "/api/register/begin", map[string]any{}), http.StatusOK, &rb)
	e.json(e.do(http.MethodPost, "/api/register/finish", newSoft(t).registerBody(rb.Challenge, "x")), http.StatusOK, nil)
	e.clk.Advance(2*time.Minute + time.Second)
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"addPasskey": rb.Challenge}); w.Code != http.StatusBadRequest {
		t.Fatalf("expired held registration: %d", w.Code)
	}
}

func TestRevokeAndRemovePasskey(t *testing.T) {
	e := newEnv(t)
	a := e.withPasskey()
	second := e.withPasskey()
	if err := e.st.Approve(store.Approval{Project: "/p", Ref: ref(itemID, "password"), ApprovedAt: t0}); err != nil {
		t.Fatal(err)
	}
	var s struct {
		Approved []struct {
			Project string `json:"project"`
			Refs    []struct {
				ID  string `json:"id"`
				Ref string `json:"ref"`
			} `json:"refs"`
		} `json:"approved"`
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &s)
	if len(s.Approved) != 1 || len(s.Approved[0].Refs) != 1 {
		t.Fatalf("approved %+v", s.Approved)
	}
	id := s.Approved[0].Refs[0].ID
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"revoke": []string{id}, "arm": "1h"}); w.Code != http.StatusBadRequest {
		t.Fatalf("revoke combined with unlock: %d", w.Code)
	}
	b := e.begin(map[string]any{"revoke": []string{id}})
	e.json(e.do(http.MethodPost, "/api/finish", a.finishBody(b.Challenge)), http.StatusOK, nil)
	pl := e.applied[0].p
	if pl.Action != "revoke" || len(pl.Approvals) != 1 || pl.Approvals[0].Project != "/p" {
		t.Fatalf("revoke payload %+v", pl)
	}

	// Removal is executed by the daemon's Apply (it also drops the seal wrap).
	b = e.begin(map[string]any{"removePasskey": second.id()})
	e.json(e.do(http.MethodPost, "/api/finish", a.finishBody(b.Challenge)), http.StatusOK, nil)
	if pl := e.applied[1].p; pl.Action != "admin" || pl.Admin != "remove-passkey "+second.id() {
		t.Fatalf("remove payload %+v", pl)
	}
	if err := e.st.RemovePasskey(second.id()); err != nil {
		t.Fatal(err)
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"removePasskey": a.id()}); w.Code != http.StatusBadRequest {
		t.Fatalf("removing the last passkey: %d", w.Code)
	}
}

func TestApplyErrorReported(t *testing.T) {
	e := newEnv(t)
	a := e.withPasskey()
	e.applyFn = func(approve.Payload) error { return fmt.Errorf("unseal failed") }
	b := e.begin(map[string]any{"arm": "1h"})
	w := e.do(http.MethodPost, "/api/finish", a.finishBody(b.Challenge))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "unseal failed") {
		t.Fatalf("apply error: %d %s", w.Code, w.Body.String())
	}
}

func TestAddPasskeyStoresTheSignedKey(t *testing.T) {
	e := newEnv(t)
	old := e.withPasskey()
	regBegin := func() string {
		var rb struct {
			Challenge string `json:"challenge"`
		}
		e.json(e.do(http.MethodPost, "/api/register/begin", map[string]any{}), http.StatusOK, &rb)
		return rb.Challenge
	}
	owner := newSoft(t)
	c1 := regBegin()
	e.json(e.do(http.MethodPost, "/api/register/finish", owner.registerBody(c1, "mine")), http.StatusOK, nil)
	// Others hold registrations under the same credential ID with keys of
	// their own. Several, so a lookup by ID alone picks a wrong one almost
	// every run whatever the map order.
	for i := 0; i < 8; i++ {
		evil := newSoft(t)
		evil.credID = owner.credID
		c := regBegin()
		e.json(e.do(http.MethodPost, "/api/register/finish", evil.registerBody(c, "evil")), http.StatusOK, nil)
	}

	b := e.begin(map[string]any{"addPasskey": c1})
	e.json(e.do(http.MethodPost, "/api/finish", old.finishBody(b.Challenge)), http.StatusOK, nil)
	pks := e.st.Passkeys()
	if len(pks) != 2 || !bytes.Equal(pks[1].PublicKeySPKI, owner.spki()) {
		t.Fatal("stored a key other than the one approved")
	}
}

func TestOnceConfirmationShowsFullAccountAndUnresolvedName(t *testing.T) {
	e := newEnv(t)
	e.withPasskey()
	target := "op://" + vaultID + "/" + itemID + "/" + strings.Repeat("s", 26) + "/password"
	for _, suffix := range []string{"a", "b"} {
		account := strings.Repeat("a", 63) + suffix
		row := e.addPending(store.Pending{Kind: store.KindAction, Project: "example", Ref: target,
			Account: account, Action: "read " + target, Sensitive: true})
		b := e.begin(map[string]any{"approve": []string{row.ID}})
		if len(b.Summary) != 1 {
			t.Fatalf("unexpected summary: %+v", b.Summary)
		}
		line := b.Summary[0]
		if line.Account != account || line.Ref != target || line.Operation != "read" || line.Display != "name not resolved" {
			t.Fatalf("confirmation does not show precise target: %+v", line)
		}
	}
}

// Final review I1: a finish verified before the decision lock is refused
// if its signer was removed while it waited, and the new passkey is not
// stored.
func TestAddPasskeyRefusedWhenSignerRemovedWhileWaiting(t *testing.T) {
	e := newEnv(t)
	old := e.withPasskey()
	other := e.withPasskey()
	var rb struct {
		Challenge string `json:"challenge"`
	}
	e.json(e.do(http.MethodPost, "/api/register/begin", map[string]any{}), http.StatusOK, &rb)
	nw := newSoft(t)
	e.json(e.do(http.MethodPost, "/api/register/finish", nw.registerBody(rb.Challenge, "mac")), http.StatusOK, nil)
	add := e.begin(map[string]any{"addPasskey": rb.Challenge})
	mu := e.h.(*server).decisionMu
	mu.Lock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- e.do(http.MethodPost, "/api/finish", old.finishBody(add.Challenge)) }()
	time.Sleep(100 * time.Millisecond) // the assertion verifies, then waits
	if err := e.st.RemovePasskey(old.id()); err != nil {
		t.Fatal(err)
	}
	mu.Unlock()
	if w := <-done; w.Code != http.StatusForbidden {
		t.Fatalf("finish by a removed signer: %d %s", w.Code, w.Body.String())
	}
	if pks := e.st.Passkeys(); len(pks) != 1 || pks[0].ID != other.id() {
		t.Fatalf("passkeys after refused add: %+v", pks)
	}
}

// Final review m5: a successful approval records when its passkey was used.
func TestApprovalRecordsLastUsed(t *testing.T) {
	e := newEnv(t)
	a := e.withPasskey()
	b := e.begin(map[string]any{"arm": "1h"})
	e.json(e.do(http.MethodPost, "/api/finish", a.finishBody(b.Challenge)), http.StatusOK, nil)
	if pks := e.st.Passkeys(); !pks[0].LastUsed.Equal(t0) {
		t.Fatalf("LastUsed = %v, want %v", pks[0].LastUsed, t0)
	}
}

// Final review m10: rows sort by first request, so re-requesting (which
// bumps Last) does not move a row under the owner's finger.
func TestPendingSortIgnoresLast(t *testing.T) {
	rows := []store.Pending{
		{ID: "old", First: t0, Last: t0.Add(time.Hour)},
		{ID: "new", First: t0.Add(time.Minute), Last: t0.Add(time.Minute)},
	}
	if got := sortedPending(rows); got[0].ID != "new" || got[1].ID != "old" {
		t.Fatalf("order %s, %s", got[0].ID, got[1].ID)
	}
}

func withRemotes(d *Deps) {
	d.Config.Remotes = []config.Remote{{Name: "mac", UID: 981, Label: "Dev Mac"}, {Name: "nas", UID: 982, Label: "NAS"}}
}

func TestStateOrigins(t *testing.T) {
	e := newEnvWith(t, withRemotes)
	e.addPending(refPending("/home/u/proj", ref(itemID, "password"), "local"))
	rp := refPending("remote:mac:/Users/x/proj", ref(itemID, "username"), "remote")
	rp.Origin = "mac"
	e.addPending(rp)
	e.gr.Apply(grants.Unlock{RemoteOpen: map[string]grants.OpenSel{"mac": {Duration: time.Hour, Sets: []string{"shared"}}}},
		map[string]config.Tier{"open": {Max: 12 * time.Hour}}, nil)
	var s struct {
		Origins []struct{ Name, Label string } `json:"origins"`
		Pending []struct {
			Project string `json:"project"`
			Origin  string `json:"origin"`
			Path    string `json:"path"`
		} `json:"pending"`
		Status struct {
			RemoteOpen map[string]struct {
				Until string   `json:"until"`
				Sets  []string `json:"sets"`
			} `json:"remote_open"`
		} `json:"status"`
	}
	w := e.do(http.MethodGet, "/api/state", nil)
	e.json(w, http.StatusOK, &s)
	if len(s.Origins) != 2 || s.Origins[0].Name != "mac" || s.Origins[0].Label != "Dev Mac" || s.Origins[1].Name != "nas" {
		t.Errorf("origins = %+v", s.Origins)
	}
	got := map[string]string{}
	paths := map[string]string{}
	for _, p := range s.Pending {
		got[p.Project] = p.Origin
		paths[p.Project] = p.Path
	}
	if paths["/home/u/proj"] != "" || paths["remote:mac:/Users/x/proj"] != "/Users/x/proj" {
		t.Errorf("row paths = %v", paths)
	}
	if got["/home/u/proj"] != "" || got["remote:mac:/Users/x/proj"] != "mac" || len(got) != 2 {
		t.Errorf("row origins = %v", got)
	}
	if o := s.Status.RemoteOpen["mac"]; o.Until == "" || len(o.Sets) != 1 || o.Sets[0] != "shared" || len(s.Status.RemoteOpen) != 1 {
		t.Errorf("remote_open = %+v", s.Status.RemoteOpen)
	}
}

func TestStateNoRemotesUnchanged(t *testing.T) {
	e := newEnv(t)
	e.addPending(refPending("/home/u/proj", ref(itemID, "password"), "local"))
	w := e.do(http.MethodGet, "/api/state", nil)
	var raw map[string]json.RawMessage
	e.json(w, http.StatusOK, &raw)
	if o, ok := raw["origins"]; ok && string(o) != "[]" && string(o) != "null" {
		t.Errorf("origins = %s", o)
	}
	var st map[string]json.RawMessage
	_ = json.Unmarshal(raw["status"], &st)
	if _, ok := st["remote_open"]; ok {
		t.Errorf("status has remote_open with no remotes")
	}
	if strings.Contains(w.Body.String(), `"origin"`) {
		t.Errorf("a local row carries an origin: %s", w.Body.String())
	}
}

func TestApprovedRemoteGrouping(t *testing.T) {
	e := newEnvWith(t, withRemotes)
	for _, a := range []store.Approval{
		{Project: "/home/u/proj", Ref: ref(itemID, "password")},
		{Project: "remote:mac:/Users/x/proj", Ref: ref(itemID, "username")},
		{Project: "remote:gone:/p", Ref: ref(itemID, "token")},
	} {
		a.ApprovedAt = t0
		if err := e.st.Approve(a); err != nil {
			t.Fatal(err)
		}
	}
	var s struct {
		Approved []struct {
			Project string `json:"project"`
			Origin  string `json:"origin"`
			Path    string `json:"path"`
		} `json:"approved"`
	}
	w := e.do(http.MethodGet, "/api/state", nil)
	e.json(w, http.StatusOK, &s)
	got := map[string]string{}
	for _, p := range s.Approved {
		got[p.Project] = p.Origin + "|" + p.Path
	}
	if got["/home/u/proj"] != "|/home/u/proj" || got["remote:mac:/Users/x/proj"] != "mac|/Users/x/proj" || got["remote:gone:/p"] != "gone|/p" {
		t.Errorf("approved groups = %v", got)
	}
}

func TestSummaryNamesRemoteOrigin(t *testing.T) {
	e := newEnvWith(t, withRemotes)
	e.withPasskey()
	rp := refPending("remote:mac:/Users/x/proj", ref(itemID, "username"), "remote")
	rp.Origin = "mac"
	p := e.addPending(rp)
	b := e.begin(map[string]any{"approve": []string{p.ID}})
	if len(b.Summary) != 1 || b.Summary[0].Origin != "Dev Mac" {
		t.Fatalf("summary = %+v", b.Summary)
	}
}

// A row from a remote that is no longer configured is still listed, with its
// origin, so the page can show it rather than hide a ticked row.
func TestStateRowOfUnconfiguredRemote(t *testing.T) {
	e := newEnvWith(t, withRemotes)
	rp := refPending("remote:gone:/p/x", ref(itemID, "username"), "remote")
	rp.Origin = "gone"
	e.addPending(rp)
	var s struct {
		Pending []struct{ Project, Origin, Path string } `json:"pending"`
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &s)
	if len(s.Pending) != 1 || s.Pending[0].Origin != "gone" || s.Pending[0].Path != "/p/x" {
		t.Fatalf("pending = %+v", s.Pending)
	}
}

const cfAccount = "0123456789abcdef0123456789abcdef"

// cfEnv is a page with minter "main" configured and its permission groups
// cached, as a verification leaves them.
func cfEnv(t *testing.T, mods ...func(*config.Cloudflare)) *env {
	t.Helper()
	e := newEnvWith(t, func(d *Deps) {
		d.Items.Cloudflare = &config.Cloudflare{HostLabel: "host-a", Minters: map[string]config.CFMinter{
			"main": {Name: "main", Kind: "account", Label: "Cloudflare: main", AccountID: cfAccount},
		}}
		for _, mod := range mods {
			mod(d.Items.Cloudflare)
		}
	})
	acct, zone := []string{"com.cloudflare.api.account"}, []string{"com.cloudflare.api.account.zone"}
	groups := []store.CFGroup{
		{ID: "pg-workers-editor", Name: "Workers Editor", Scopes: acct},
		{ID: "pg-workers-scripts-write", Name: "Workers Scripts Write", Scopes: acct},
		{ID: "pg-workers-routes-write", Name: "Workers Routes Write", Scopes: zone},
		{ID: "pg-dns-write", Name: "DNS Write", Scopes: zone},
	}
	if err := e.st.UpdateCF(func(s *store.CFState) error {
		s.Minters = map[string]store.CFMinterStatus{"main": {Status: "active", Groups: groups}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

// cfRow queues a scope request the way the broker does: canonical scope with
// the account filled in, and its digest.
func (e *env) cfRow(project, scope string) store.Pending {
	e.t.Helper()
	s, err := cfscope.Parse([]byte(scope))
	if err != nil {
		e.t.Fatal(err)
	}
	s.Accounts[0].AccountID = cfAccount
	return e.addPending(store.Pending{Kind: store.KindCFScope, Project: project, CFMinter: s.Minter,
		CFScope: s.Canonical(), Digest: s.Digest(), Reason: "deploy", DenyKey: "cf:" + project, Sensitive: true})
}

func cfSelOf(row store.Pending) map[string]any {
	return map[string]any{"cf": map[string]any{row.ID: map[string]string{"mode": "daily", "digest": row.Digest}}}
}

type cfLineJSON struct {
	Group      string   `json:"group"`
	Resources  []string `json:"resources"`
	Broad      []string `json:"broad"`
	Unresolved bool     `json:"unresolved"`
}

type cfViewJSON struct {
	Minter      string       `json:"minter"`
	MinterLabel string       `json:"minterLabel"`
	Account     string       `json:"account"`
	Mode        string       `json:"mode"`
	Modes       []string     `json:"modes"`
	Digest      string       `json:"digest"`
	Lines       []cfLineJSON `json:"lines"`
}

func lineFor(t *testing.T, lines []cfLineJSON, group string) cfLineJSON {
	t.Helper()
	for _, l := range lines {
		if l.Group == group {
			return l
		}
	}
	t.Fatalf("no line for %q in %+v", group, lines)
	return cfLineJSON{}
}

// The pending row names every group by its real name (also when the manifest
// used an ID), every resource by name, and marks broad grants.
func TestCFPendingView(t *testing.T) {
	e := cfEnv(t)
	row := e.cfRow("/work/site", `{"minter":"main","account":["pg-workers-editor","Workers Editor"],"zones":{"example.test":["Workers Routes Write"]}}`)
	var st struct {
		Pending []struct {
			ID        string      `json:"id"`
			Kind      string      `json:"kind"`
			Project   string      `json:"project"`
			Sensitive bool        `json:"sensitive"`
			CF        *cfViewJSON `json:"cf"`
		} `json:"pending"`
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &st)
	if len(st.Pending) != 1 || st.Pending[0].CF == nil {
		t.Fatalf("pending = %+v", st.Pending)
	}
	p := st.Pending[0]
	if p.ID != row.ID || p.Kind != store.KindCFScope || p.Project != "/work/site" || !p.Sensitive {
		t.Fatalf("row = %+v", p)
	}
	v := p.CF
	if v.Minter != "main" || v.MinterLabel != "Cloudflare: main" || v.Account != cfAccount || v.Digest != row.Digest ||
		!slices.Equal(v.Modes, []string{"daily"}) {
		t.Fatalf("view = %+v", v)
	}
	if len(v.Lines) != 2 {
		t.Fatalf("lines = %+v", v.Lines)
	}
	editor := lineFor(t, v.Lines, "Workers Editor")
	if !slices.Equal(editor.Resources, []string{cfAccount + " account"}) {
		t.Errorf("editor resources = %v", editor.Resources)
	}
	if !slices.Contains(editor.Broad, "all Workers") || !slices.Contains(editor.Broad, "account-level write") {
		t.Errorf("editor broad marks = %v", editor.Broad)
	}
	routes := lineFor(t, v.Lines, "Workers Routes Write")
	if !slices.Equal(routes.Resources, []string{cfAccount + " zone example.test"}) || len(routes.Broad) != 0 {
		t.Errorf("routes line = %+v", routes)
	}
}

// The confirmation shown before the passkey prompt lists every group and
// resource, and the signed payload carries the decision with its row.
func TestCFSummaryLines(t *testing.T) {
	e := cfEnv(t)
	e.withPasskey()
	row := e.cfRow("/work/site", `{"minter":"main","account":["Workers Scripts Write"],"zones":{"example.test":["Workers Routes Write"],"other.test":["DNS Write"]}}`)
	var b struct {
		Payload string `json:"payload"`
		PRFSalt string `json:"prfSalt"`
		Summary []struct {
			Kind      string      `json:"kind"`
			Sensitive bool        `json:"sensitive"`
			Project   string      `json:"project"`
			CF        *cfViewJSON `json:"cf"`
		} `json:"summary"`
	}
	e.json(e.do(http.MethodPost, "/api/begin", cfSelOf(row)), http.StatusOK, &b)
	if len(b.Summary) != 1 || b.Summary[0].CF == nil {
		t.Fatalf("summary = %+v", b.Summary)
	}
	l := b.Summary[0]
	if l.Kind != "Approve" || !l.Sensitive || l.Project != "/work/site" || l.CF.Mode != "daily" || l.CF.Minter != "main" || l.CF.Account != cfAccount {
		t.Fatalf("line = %+v", l)
	}
	var resources []string
	var groups []string
	for _, x := range l.CF.Lines {
		groups = append(groups, x.Group)
		resources = append(resources, x.Resources...)
	}
	slices.Sort(groups)
	slices.Sort(resources)
	if !slices.Equal(groups, []string{"DNS Write", "Workers Routes Write", "Workers Scripts Write"}) {
		t.Errorf("groups = %v", groups)
	}
	if !slices.Equal(resources, []string{cfAccount + " account", cfAccount + " zone example.test", cfAccount + " zone other.test"}) {
		t.Errorf("resources = %v", resources)
	}
	for _, want := range []string{`"pending":["` + row.ID + `"]`, `"digest":"` + row.Digest + `"`, `"mode":"daily"`, `"kind":"scope"`} {
		if !strings.Contains(b.Payload, want) {
			t.Errorf("payload lacks %s: %s", want, b.Payload)
		}
	}
	if b.PRFSalt == "" {
		t.Error("a Cloudflare approval reads the sealed minter; it must request PRF output")
	}
}

// A selection made against what the page showed earlier is refused: the
// digest the owner saw must be the row's.
func TestCFDigestMismatchRefused(t *testing.T) {
	e := cfEnv(t)
	row := e.cfRow("/work/site", `{"minter":"main","account":["Workers Scripts Write"]}`)
	stale := cfSelOf(row)
	stale["cf"] = map[string]any{row.ID: map[string]string{"mode": "daily", "digest": strings.Repeat("0", 64)}}
	if w := e.do(http.MethodPost, "/api/begin", stale); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "changed since the page showed it") {
		t.Fatalf("stale digest: %d %s", w.Code, w.Body.String())
	}

	for name, sel := range map[string]map[string]any{
		"stored mode":      {"cf": map[string]any{row.ID: map[string]string{"mode": "stored", "digest": row.Digest}}},
		"no mode":          {"cf": map[string]any{row.ID: map[string]string{"digest": row.Digest}}},
		"approve list":     {"approve": []string{row.ID}},
		"unknown row":      {"cf": map[string]any{"nope": map[string]string{"mode": "daily", "digest": row.Digest}}},
		"cf beside revoke": {"cf": map[string]any{row.ID: map[string]string{"mode": "daily", "digest": row.Digest}}, "cfRevoke": []string{"/work/site"}},
	} {
		if w := e.do(http.MethodPost, "/api/begin", sel); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	// A stored row whose scope no longer matches its digest is refused too.
	tampered := e.addPending(store.Pending{Kind: store.KindCFScope, Project: "/work/x", CFMinter: "main",
		CFScope: json.RawMessage(`{"minter":"main","account":["Workers Editor"]}`), Digest: row.Digest, DenyKey: "cf:/work/x"})
	if w := e.do(http.MethodPost, "/api/begin", cfSelOf(tampered)); w.Code != http.StatusBadRequest {
		t.Errorf("tampered row: %d %s", w.Code, w.Body.String())
	}
	if len(e.applied) != 0 {
		t.Fatal("a refused selection reached Apply")
	}
}

// A group the minter does not report cannot be shown by name, so it cannot
// be approved.
func TestCFUnresolvedRefused(t *testing.T) {
	e := cfEnv(t)
	row := e.cfRow("/work/site", `{"minter":"main","account":["Workers Teleport Write"]}`)
	w := e.do(http.MethodPost, "/api/begin", cfSelOf(row))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Workers Teleport Write") {
		t.Fatalf("begin: %d %s", w.Code, w.Body.String())
	}
	if err := e.st.UpdateCF(func(s *store.CFState) error { s.Minters = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	ok := e.cfRow("/work/other", `{"minter":"main","account":["Workers Scripts Write"]}`)
	if w := e.do(http.MethodPost, "/api/begin", cfSelOf(ok)); w.Code != http.StatusBadRequest {
		t.Fatalf("begin without a verified minter: %d %s", w.Code, w.Body.String())
	}
}

func TestCFRevokeSelection(t *testing.T) {
	e := cfEnv(t)
	if err := e.st.UpdateCF(func(s *store.CFState) error {
		s.Scopes = append(s.Scopes, store.CFScopeApproval{Project: "/work/site", Minter: "main", Mode: "daily"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var b struct {
		Payload string `json:"payload"`
		Summary []struct {
			Kind    string `json:"kind"`
			Project string `json:"project"`
		} `json:"summary"`
	}
	e.json(e.do(http.MethodPost, "/api/begin", map[string]any{"cfRevoke": []string{"/work/site"}}), http.StatusOK, &b)
	if !strings.Contains(b.Payload, `"action":"revoke"`) || !strings.Contains(b.Payload, `"cf_revoke":["/work/site"]`) {
		t.Fatalf("payload %s", b.Payload)
	}
	if len(b.Summary) != 1 || b.Summary[0].Kind != "Revoke" || b.Summary[0].Project != "/work/site" {
		t.Fatalf("summary %+v", b.Summary)
	}
	for _, sel := range []map[string]any{
		{"cfRevoke": []string{"/work/none"}},
		{"cfRevoke": []string{"/work/site", "/work/site"}},
	} {
		if w := e.do(http.MethodPost, "/api/begin", sel); w.Code != http.StatusBadRequest {
			t.Errorf("%v: %d %s", sel, w.Code, w.Body.String())
		}
	}
}

// Two scope requests for one project cannot be approved together.
func TestCFOnePerProject(t *testing.T) {
	e := cfEnv(t)
	a := e.cfRow("/work/site", `{"minter":"main","account":["Workers Scripts Write"]}`)
	b := e.cfRow("/work/site", `{"minter":"main","account":["Workers Scripts Write","Workers Editor"]}`)
	sel := map[string]any{"cf": map[string]any{
		a.ID: map[string]string{"mode": "daily", "digest": a.Digest},
		b.ID: map[string]string{"mode": "daily", "digest": b.Digest},
	}}
	w := e.do(http.MethodPost, "/api/begin", sel)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "one Cloudflare scope per project") {
		t.Fatalf("begin: %d %s", w.Code, w.Body.String())
	}
	e.json(e.do(http.MethodPost, "/api/begin", cfSelOf(a)), http.StatusOK, nil)
}

// cfChangeRow queues a per-change request the way the broker does.
func (e *env) cfChangeRow(project, scope string, lifetime time.Duration) store.Pending {
	e.t.Helper()
	s, err := cfscope.Parse([]byte(scope))
	if err != nil {
		e.t.Fatal(err)
	}
	s.Minter = "main"
	s.Accounts[0].AccountID = cfAccount
	digest := cfscope.ChangeDigest(s.Canonical(), "main", lifetime)
	return e.addPending(store.Pending{Kind: store.KindCFChange, Project: project, CFMinter: "main", CFScope: s.Canonical(),
		CFLifetime: lifetime, Digest: digest, Reason: "move DNS", DenyKey: "cf-change:" + digest, Sensitive: true})
}

func cfHoursSel(row store.Pending, hours int) map[string]any {
	return map[string]any{"cf": map[string]any{row.ID: map[string]any{"digest": row.Digest, "hours": hours}}}
}

// A change row shows its scope and lifetime with whole-hour chips up to the
// lifetime asked, and is approved with hours, never above the request's.
func TestCFChangeRow(t *testing.T) {
	e := cfEnv(t)
	e.withPasskey()
	row := e.cfChangeRow("/work/site", `{"zones":{"example.test":["DNS Write"]}}`, 3*time.Hour)
	var st struct {
		Pending []struct {
			ID string `json:"id"`
			CF *struct {
				cfViewJSON
				Change   bool   `json:"change"`
				Lifetime string `json:"lifetime"`
				Hours    []struct {
					Label   string `json:"label"`
					Hours   int    `json:"hours"`
					Default bool   `json:"default"`
				} `json:"hours"`
				Problem string `json:"problem"`
			} `json:"cf"`
		} `json:"pending"`
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &st)
	if len(st.Pending) != 1 || st.Pending[0].CF == nil {
		t.Fatalf("pending = %+v", st.Pending)
	}
	v := st.Pending[0].CF
	if !v.Change || v.Lifetime != "3h" || v.Problem != "" || v.Digest != row.Digest || len(v.Modes) != 0 || v.Minter != "main" {
		t.Fatalf("view = %+v", v)
	}
	var hours []int
	for _, h := range v.Hours {
		hours = append(hours, h.Hours)
		if h.Default != (h.Hours == 3) {
			t.Errorf("chip %+v default", h)
		}
	}
	if !slices.Equal(hours, []int{1, 2, 3}) {
		t.Fatalf("hour chips = %+v", v.Hours)
	}
	if dns := lineFor(t, v.Lines, "DNS Write"); !slices.Equal(dns.Resources, []string{cfAccount + " zone example.test"}) {
		t.Fatalf("lines = %+v", v.Lines)
	}
	for name, sel := range map[string]map[string]any{
		"above the request": cfHoursSel(row, 4),
		"zero":              cfHoursSel(row, 0),
		"with a mode":       {"cf": map[string]any{row.ID: map[string]any{"digest": row.Digest, "hours": 1, "mode": "daily"}}},
		"stale digest":      {"cf": map[string]any{row.ID: map[string]any{"digest": strings.Repeat("0", 64), "hours": 1}}},
	} {
		if w := e.do(http.MethodPost, "/api/begin", sel); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	// A scope row takes a mode, never hours.
	scopeRow := e.cfRow("/work/other", `{"minter":"main","account":["Workers Scripts Write"]}`)
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"cf": map[string]any{scopeRow.ID: map[string]any{"mode": "daily", "digest": scopeRow.Digest, "hours": 2}}}); w.Code != http.StatusBadRequest {
		t.Errorf("hours on a scope row: %d %s", w.Code, w.Body.String())
	}
	var b struct {
		Payload string `json:"payload"`
		Summary []struct {
			Kind string `json:"kind"`
			CF   *struct {
				Lifetime string `json:"lifetime"`
			} `json:"cf"`
		} `json:"summary"`
	}
	e.json(e.do(http.MethodPost, "/api/begin", cfHoursSel(row, 2)), http.StatusOK, &b)
	if len(b.Summary) != 1 || b.Summary[0].CF == nil || b.Summary[0].CF.Lifetime != "2h" {
		t.Fatalf("summary = %+v", b.Summary)
	}
	for _, want := range []string{`"kind":"change"`, `"lifetime_ns":7200000000000`, `"digest":"` + row.Digest + `"`, `"pending":["` + row.ID + `"]`} {
		if !strings.Contains(b.Payload, want) {
			t.Errorf("payload lacks %s: %s", want, b.Payload)
		}
	}
	// A change and a scope for one project may share an approval: they are
	// recorded apart, so neither can replace the other.
	sel := map[string]any{"cf": map[string]any{
		row.ID: map[string]any{"digest": row.Digest, "hours": 1},
	}}
	same := e.cfRow("/work/site", `{"minter":"main","account":["Workers Scripts Write"]}`)
	sel["cf"].(map[string]any)[same.ID] = map[string]any{"mode": "daily", "digest": same.Digest}
	e.json(e.do(http.MethodPost, "/api/begin", sel), http.StatusOK, nil)
}
