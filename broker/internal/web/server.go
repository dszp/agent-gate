// Package web serves the approval page: the owner sees pending agent requests
// and what is unlocked, ticks what to allow, and approves it with one passkey
// assertion.
//
// The page never decides what gets executed. /api/begin turns the ticked
// selection into an approve.Payload built from server state (pending entries
// are looked up by ID; no project or ref text from the browser is trusted),
// issues a challenge over it, and returns plain-language summary lines built
// from that stored payload. /api/finish verifies the assertion, redeems the
// challenge and hands exactly the stored payload to Deps.Apply. Nothing in the
// finish request other than the assertion and the PRF output is read.
//
// Text that agents control (project, ref, reason) and anything derived from
// it is passed through visible() before it reaches the page or a summary line:
// format characters such as bidi overrides and zero-width spaces are rendered
// as explicit markers.
package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/policy"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

//go:embed static
var staticFS embed.FS

const (
	maxBody    = 64 << 10
	displayMax = 300 // runes of agent text shown before truncating
	// projectMax fits the longest project key the socket accepts: the label
	// plus a "remote:<name>:" prefix (remote names are at most 32 runes).
	projectMax = rpc.ProjectLabelMax + len("remote:") + 32 + len(":")
	refMax     = 320
	nameMax    = 120
	denyMax    = 50
	denyIDMax  = 64 // bytes per ID in a failed deny audit
	labelMax   = 64
	prfMax     = 64
	rateN      = 10
	rateWindow = time.Minute
	heldTTL    = 2 * time.Minute // registrations and unapproved new credentials live this long
	heldMax    = 16
	regMax     = 256
	beginN     = 60 // the page prefetches a challenge on every selection change
	// Activity: the page lists the last activityWindow of decisions, at most
	// activityMax; the history view pages back historyPage at a time.
	activityWindow = 72 * time.Hour
	activityMax    = 200
	historyPage    = 100
	unresolved     = "name not resolved"
	removePrefix   = "remove-passkey "

	credentialIDMax      = 255 // bytes in a registered credential ID
	credentialDisplayMax = 344 // base64url characters in a confirmation
)

// Deps are the broker parts the page reads and the daemon hooks it calls.
type Deps struct {
	Config     *config.Config
	Items      *config.Items
	Store      *store.Store
	Grants     *grants.State
	Audit      *audit.Log
	Challenges *approve.Challenges
	Verifier   approve.Verifier
	// PRFSalt is the fixed PRF input the seal's wraps were made with. It is
	// sent to the browser only in a /api/begin response whose payload needs
	// sealed data.
	PRFSalt []byte
	Clock   grants.Clock
	// WhoIs maps a request's remote address to the tailnet node's stable ID
	// (tsnet LocalClient.WhoIs in production). Every request from a node not
	// in Config.AllowedNodes is refused.
	WhoIs func(remoteAddr string) (nodeID string, err error)
	// Apply executes a verified payload: the one stored when the challenge
	// was issued, never anything from the finish request. pk is the passkey
	// that signed, prf its PRF output (nil when absent; unauthenticated, so
	// only the seal unwrap may consume it), platform from approve.Platform.
	//
	// The daemon must execute every component: Approvals plus Pending (store
	// the approvals, answer waiters, remove the pending rows), Once (grant
	// one-time use bound to each request), Unlock (unseal with prf, then
	// grants.Apply), Action "revoke" (remove each listed approval) and
	// Action "admin" with Admin "remove-passkey <id>" (remove the passkey and
	// its seal wrap). Approval.Passkey is left empty in the payload because
	// the signing key is not known when it is issued; record pk.ID.
	// Pending decisions are all-or-nothing. Apply must error if any referenced
	// pending ID is no longer pending. A RefVerificationError can report that
	// an explicitly selected unlock was applied independently.
	//
	// add-passkey payloads are not passed to Apply: only this package holds
	// the new credential. It checks it against the signed NewPasskey and
	// hands it to AddPasskey.
	// start is when the finish request arrived; the daemon's budget for the
	// decision runs from there so the response fits the write deadline.
	Apply func(start time.Time, p approve.Payload, pk store.Passkey, prf []byte, platform string) error
	// Deny answers waiters with denied, starts the cooldown and removes the
	// pending rows. It runs without a passkey assertion. Deny is all-or-nothing
	// and must error if any ID is no longer pending.
	Deny func(ids []string) error
	// AddPasskey stores a new credential approved by signer, under the same
	// lock as every other decision, and must refuse if signer (ID and public
	// key) is no longer registered. Nil stores it directly.
	AddPasskey func(signer, added store.Passkey) error
	// AdminPayload returns the immutable request fields to sign for an admin row.
	AdminPayload func(id string) (approve.Payload, bool)
	// Lock serializes locking with authorization and secret release.
	Lock func(what grants.Target) error
	// Cloudflare reports the live minted tokens and the minters' state for the
	// page. It reads state only: no network call, no broker lock. Nil, or no
	// configured minter, leaves Cloudflare off the page.
	Cloudflare func() cfmint.Snapshot
	// CFLock deletes one Cloudflare token record, or every one when recordID
	// is "", and stops further mints until the next daily arm. It runs the
	// Cloudflare calls itself and must not take the broker lock (ruling F14);
	// a *cfmint.Error with word "not_found" names an unknown record.
	CFLock func(recordID string) error
	// CFLockChange ends an approved per-change request by its ID, minted or
	// not, so it is never minted. Like CFLock it must not take the broker
	// lock; a *cfmint.Error with word "not_found" names an unknown change.
	CFLockChange func(changeID string) error
	// GitHub reports the live GitHub tokens, approved changes and minter
	// statuses. Nil leaves GitHub off the page.
	GitHub func() ghmint.Snapshot
	// GHLock revokes one GitHub token record, or every one when recordID is
	// empty; GHLockChange ends an approved per-change request by its ID.
	// Both make GitHub calls and must not take the broker lock.
	GHLock       func(recordID string) error
	GHLockChange func(changeID string) error
	// EnrollCode consumes a root-printed one-time code. It is consulted only
	// while no passkey is registered.
	EnrollCode func(code string) bool
	// WrapState reports a passkey's PRF wrap and the platform flags that
	// count, from the state require_prf checks. Nil reports "none" and the
	// stored flags.
	WrapState func(id string) WrapView
	// DecisionMu serializes decisions across every origin's page (Ruling S).
	// Nil gives this page its own.
	DecisionMu *DecisionLock
	// Events carries change pings to open pages (/api/events). The daemon
	// shares one across pages and calls Notify on every state change. Nil
	// gives this page its own, which nothing notifies.
	Events *Events
}

// RefVerificationError reports deferred references that kept an approval
// from being recorded. IDs were checked and 1Password does not have them;
// Unchecked could not be checked (1Password unreachable, timeout, token or
// route unavailable). The pending decisions were left intact.
type RefVerificationError struct {
	IDs       []string
	Unchecked []string
	// NonCanonical exist in 1Password but the signed ref is not the
	// canonical identity (a sectioned field named without its section).
	NonCanonical []string
	Unlocked     bool
}

func (e *RefVerificationError) Error() string {
	parts := []string{}
	if len(e.IDs) > 0 {
		parts = append(parts, "references not found for requests "+strings.Join(e.IDs, ", "))
	}
	if len(e.Unchecked) > 0 {
		parts = append(parts, "could not reach 1Password for requests "+strings.Join(e.Unchecked, ", "))
	}
	if len(e.NonCanonical) > 0 {
		parts = append(parts, "references not in canonical form for requests "+strings.Join(e.NonCanonical, ", "))
	}
	return strings.Join(parts, "; ")
}

// ApplyRefusal reports an approval that was not applied: no approval,
// unlock or grant was recorded. Changed names what was saved anyway before
// the refusal (facts such as PRF results or a refreshed inventory), so the
// page never says "nothing was changed" when something was.
type ApplyRefusal struct {
	Reason  string
	Changed []string
}

func (e *ApplyRefusal) Error() string { return e.Message() }

// Message is the page's text for the refusal.
func (e *ApplyRefusal) Message() string {
	if len(e.Changed) == 0 {
		return e.Reason + "; nothing was changed"
	}
	return e.Reason + "; no approval, unlock or grant was recorded, but these were saved: " + strings.Join(e.Changed, ", ")
}

// AdmissionMax is how long a page request may wait to be admitted (behind a
// reload or another decision) counted from its arrival. It leaves the
// response reserve inside the server's 45 s write deadline.
var AdmissionMax = 40 * time.Second

type arrivalKey struct{}

// WithArrival records when a request reached the server, before any wait
// for admission, so the page's deadlines count that wait.
func WithArrival(r *http.Request, t time.Time) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), arrivalKey{}, t))
}

func arrival(r *http.Request) time.Time {
	if t, ok := r.Context().Value(arrivalKey{}).(time.Time); ok {
		return t
	}
	return time.Now()
}

// DecisionLock is a mutex whose waits can give up at a deadline. The zero
// value is unlocked.
type DecisionLock struct {
	once sync.Once
	ch   chan struct{}
}

func (l *DecisionLock) init() { l.once.Do(func() { l.ch = make(chan struct{}, 1) }) }

// Lock waits without a deadline.
func (l *DecisionLock) Lock() { l.init(); l.ch <- struct{}{} }

// LockBy waits until deadline and reports whether it took the lock.
func (l *DecisionLock) LockBy(deadline time.Time) bool {
	l.init()
	select {
	case l.ch <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case l.ch <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

// TryLock takes the lock only if it is free.
func (l *DecisionLock) TryLock() bool {
	l.init()
	select {
	case l.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l *DecisionLock) Unlock() { <-l.ch }

// WrapView is one passkey's PRF state: State is "proven" (an unwrap proved
// the current durable wrap), "not yet" (a wrap exists, unproven) or "none";
// PRF holds the per-platform unwrap results proven against that wrap.
type WrapView struct {
	State string
	PRF   map[string]bool
}

type regEntry struct {
	enrol bool
	exp   time.Time
}

type heldCred struct {
	pk  store.Passkey
	exp time.Time
}

type server struct {
	d       Deps
	allowed map[string]bool
	static  fs.FS
	mux     *http.ServeMux

	// beginRate covers the selection the page prefetches; actionRate the
	// owner-started revoke and passkey changes, so prefetching after a burst
	// of pushed requests cannot use up their budget.
	beginRate, actionRate, regRate, refusedRate limiter
	decisionMu                                  *DecisionLock

	mu   sync.Mutex
	regs map[string]regEntry // registration challenge -> how it was authorized
	held map[string]heldCred // registration challenge -> credential awaiting approval
}

// New returns the page's handler. It panics on a nil required dependency,
// which is a wiring bug.
func New(d Deps) http.Handler {
	if d.Config == nil || d.Items == nil || d.Store == nil || d.Grants == nil || d.Audit == nil ||
		d.Challenges == nil || d.Clock == nil || d.WhoIs == nil || d.Apply == nil || d.Deny == nil || d.EnrollCode == nil {
		panic("web: missing dependency")
	}
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	s := &server{
		d: d, allowed: map[string]bool{}, static: sub, mux: http.NewServeMux(),
		regs: map[string]regEntry{}, held: map[string]heldCred{}, decisionMu: d.DecisionMu,
	}
	s.beginRate.n = beginN
	if s.decisionMu == nil {
		s.decisionMu = &DecisionLock{}
	}
	if s.d.Events == nil {
		s.d.Events = NewEvents()
	}
	for _, n := range d.Config.AllowedNodes {
		if n != "" {
			s.allowed[n] = true
		}
	}
	s.mux.HandleFunc("GET /{$}", s.page)
	s.mux.HandleFunc("GET /r/{id}", s.page)
	s.mux.HandleFunc("GET /activity", s.page)
	s.mux.HandleFunc("GET /api/activity", s.activity)
	for _, f := range []string{"app.js", "app.css", "manifest.webmanifest", "icon-192.png", "icon-512.png"} {
		s.mux.HandleFunc("GET /"+f, s.asset(f))
	}
	s.mux.HandleFunc("GET /api/state", s.state)
	s.mux.HandleFunc("GET /api/events", s.events)
	s.mux.HandleFunc("POST /api/begin", s.begin)
	s.mux.HandleFunc("POST /api/finish", s.finish)
	s.mux.HandleFunc("POST /api/deny", s.deny)
	s.mux.HandleFunc("POST /api/lock", s.lock)
	s.mux.HandleFunc("POST /api/register/begin", s.registerBegin)
	s.mux.HandleFunc("POST /api/register/finish", s.registerFinish)
	return s
}

// --- gate: headers, node allowlist, host, method, origin ---

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")

	node, err := s.d.WhoIs(r.RemoteAddr)
	if err != nil || !s.allowed[node] {
		detail := "node not allowed: " + node
		if err != nil {
			detail = "whois failed"
		}
		s.refuse(w, r, detail)
		return
	}
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if host != s.d.Verifier.RPID {
		s.refuse(w, r, "host does not match RP ID: "+r.Host)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		apiError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// Browsers send Origin on every POST; a missing one is not the page.
	origin := r.Header.Get("Origin")
	if (origin != "" || r.Method == http.MethodPost) && origin != s.d.Verifier.Origin {
		apiError(w, http.StatusForbidden, "foreign origin")
		return
	}
	if r.Method == http.MethodPost {
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
			apiError(w, http.StatusUnsupportedMediaType, "send application/json")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	}
	s.mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), nodeKey{}, node)))
}

type nodeKey struct{}

// nodeOf is the allowed tailnet node the gate identified for r.
func nodeOf(r *http.Request) string {
	node, _ := r.Context().Value(nodeKey{}).(string)
	return node
}

func (s *server) refuse(w http.ResponseWriter, r *http.Request, detail string) {
	if s.refusedRate.allow(s.d.Clock.Now()) {
		s.audit(audit.Event{Type: "web-refused", Result: "refused", Detail: visible(detail + " from " + r.RemoteAddr)})
	}
	apiError(w, http.StatusForbidden, "forbidden")
}

func (s *server) audit(e audit.Event) {
	// A failed audit write must not change what the page answers; the
	// daemon's own writes surface log failures.
	_ = s.d.Audit.Write(e)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// decode reads one JSON value. Strict decoding also rejects unknown fields,
// trailing data and duplicate object members.
func decode(w http.ResponseWriter, r *http.Request, into any, strict bool) bool {
	var err error
	if strict {
		var body []byte
		body, err = io.ReadAll(r.Body)
		if err == nil {
			err = scanJSON(body)
		}
		if err == nil {
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.DisallowUnknownFields()
			err = dec.Decode(into)
		}
	} else {
		err = json.NewDecoder(r.Body).Decode(into)
	}
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			apiError(w, http.StatusRequestEntityTooLarge, "request too large")
		} else {
			apiError(w, http.StatusBadRequest, "bad request body")
		}
		return false
	}
	return true
}

// scanJSON checks member uniqueness at every object depth and rejects trailing
// values. Fold each key the same way Go matches JSON names to struct fields.
func scanJSON(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	type container struct {
		keys   map[string]struct{} // nil for an array
		hasKey bool
	}
	var stack []container
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if n := len(stack); n > 0 {
			top := &stack[n-1]
			if top.keys != nil {
				if !top.hasKey {
					if name, ok := tok.(string); ok {
						key := strings.Map(foldRune, name)
						if _, dup := top.keys[key]; dup {
							return errors.New("duplicate JSON member")
						}
						top.keys[key] = struct{}{}
						top.hasKey = true
						continue
					}
				}
				top.hasKey = false
			}
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, container{keys: map[string]struct{}{}})
		case json.Delim('['):
			stack = append(stack, container{})
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 {
			_, err := dec.Token()
			if err == io.EOF {
				return nil
			}
			return errors.New("trailing JSON data")
		}
	}
}

func foldRune(r rune) rune {
	for {
		next := unicode.SimpleFold(r)
		if next <= r {
			return next
		}
		r = next
	}
}

// limiter allows n events (rateN when zero) per rateWindow across all callers.
type limiter struct {
	n  int
	mu sync.Mutex
	at []time.Time
}

func (l *limiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	keep := l.at[:0]
	for _, t := range l.at {
		if now.Sub(t) < rateWindow {
			keep = append(keep, t)
		}
	}
	l.at = keep
	n := l.n
	if n == 0 {
		n = rateN
	}
	if len(l.at) >= n {
		return false
	}
	l.at = append(l.at, now)
	return true
}

// --- static ---

var contentTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8", ".webmanifest": "application/manifest+json",
	".png": "image/png",
}

func (s *server) serveFile(w http.ResponseWriter, name string) {
	b, err := fs.ReadFile(s.static, name)
	if err != nil {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", contentTypes[name[strings.LastIndexByte(name, '.'):]])
	w.Write(b)
}

func (s *server) page(w http.ResponseWriter, _ *http.Request) { s.serveFile(w, "index.html") }

func (s *server) asset(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { s.serveFile(w, name) }
}

// --- display helpers ---

// hidden reports runes that render invisibly or reorder text.
func hidden(r rune) bool {
	return r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
		unicode.In(r, unicode.Zl, unicode.Zp, unicode.Co) || (unicode.Is(unicode.Zs, r) && r != ' ') ||
		unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// visible marks hidden runs and limits general text such as reasons and audit details.
func visible(s string) string {
	out, _ := renderVisible(s, displayMax, 0, false)
	return out
}

// renderVisible applies either a source limit or a rendered limit. A hidden
// run is never cut in the middle. Exact rendering preserves each code point
// and escapes literal marker delimiters so signed fields remain distinguishable.
func renderVisible(s string, sourceMax, outputMax int, exact bool) (string, bool) {
	var b strings.Builder
	source, output := 0, 0
	for len(s) > 0 {
		if sourceMax > 0 && source >= sourceMax {
			fmt.Fprintf(&b, "… (%d more characters)", utf8.RuneCountInString(s))
			return b.String(), true
		}
		r, size := utf8.DecodeRuneInString(s)
		part, count, width := string(r), 1, 1
		if hidden(r) || (exact && (r == '⟦' || r == '⟧')) {
			mixed := false
			for size < len(s) {
				next, n := utf8.DecodeRuneInString(s[size:])
				if !hidden(next) || (exact && next != r) {
					break
				}
				mixed = mixed || next != r
				size += n
				count++
			}
			switch {
			case mixed:
				part = fmt.Sprintf("⟦%d hidden⟧", count)
			case count > 1:
				part = fmt.Sprintf("⟦%d× U+%04X⟧", count, r)
			default:
				part = fmt.Sprintf("⟦U+%04X⟧", r)
			}
			width = utf8.RuneCountInString(part)
		}
		s = s[size:]
		if outputMax > 0 && (output+width > outputMax || (output+width == outputMax && len(s) > 0)) {
			b.WriteRune('…')
			return b.String(), true
		}
		b.WriteString(part)
		source += count
		output += width
	}
	return b.String(), false
}

// visibleBlock renders signed multi-line text losslessly: newlines and tabs
// stay as they are, every other hidden or control character becomes a
// marker, and nothing is cut.
func visibleBlock(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		i := strings.IndexAny(s, "\n\t")
		if i < 0 {
			i = len(s)
		}
		out, _ := renderVisible(s[:i], 0, 0, true)
		b.WriteString(out)
		if i < len(s) {
			b.WriteByte(s[i])
			i++
		}
		s = s[i:]
	}
	return b.String()
}

func label(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > labelMax {
		s = string([]rune(s)[:labelMax])
	}
	if s == "" {
		return "passkey"
	}
	return s
}

// displayName looks a ref up in the non-secret names cache.
func displayName(account, ref string, names store.NameCache) string {
	if account != "" {
		if label := names.Items[account+"\x00"+ref]; label != "" {
			if r, err := manifest.ParseRef(ref); err == nil {
				if vault := names.AccountVaults[account][r.Vault]; vault != "" {
					return vault + " / " + label
				}
			}
			return label
		}
		return unresolved
	}
	r, err := manifest.ParseRef(ref)
	if err != nil {
		return unresolved
	}
	keys := []string{r.Vault + "/" + r.Item}
	if r.Field != "" {
		keys = append([]string{r.Vault + "/" + r.Item + "/" + r.Field}, keys...)
	}
	for _, k := range keys {
		if item, ok := names.Items[k]; ok {
			if v, ok := names.Vaults[r.Vault]; ok {
				return v + " / " + item
			}
			return item
		}
	}
	return unresolved
}

type refFields struct {
	Project string `json:"project,omitempty"`
	Ref     string `json:"ref,omitempty"`
	Display string `json:"display,omitempty"`
}

func refText(project, ref, display string) (refFields, string) {
	p, cutProject := renderVisible(project, 0, projectMax, true)
	r, cutRef := renderVisible(ref, 0, refMax, true)
	d, _ := renderVisible(display, 0, nameMax, false)
	fields := refFields{Project: p, Ref: r, Display: d}
	switch {
	case cutProject:
		return fields, "project"
	case cutRef:
		return fields, "ref"
	default:
		return fields, ""
	}
}

// remotePath is a project key without its remote:<name>: prefix, "" for a
// key that is not a remote one.
func remotePath(project string) string {
	if config.RemoteOfProject(project) == "" {
		return ""
	}
	_, rest, _ := strings.Cut(strings.TrimPrefix(project, "remote:"), ":")
	return rest
}

// originLabel is the label of a configured remote machine, or its name when
// it is no longer configured; "" stays "" (this host).
func (s *server) originLabel(name string) string {
	if name == "" {
		return ""
	}
	for _, r := range s.d.Config.Remotes {
		if r.Name == name {
			return visible(r.Label)
		}
	}
	return visible(name)
}

func fmtDur(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

// durRe admits what the page's chips and Custom field produce. It keeps
// ParseFloat's extras (inf, nan, exponents, hex, signs) away from
// config.ParseDuration, which would otherwise accept them.
var durRe = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,3})?[mhd]?$`)

func parseDur(s string, max time.Duration) (time.Duration, error) {
	if !durRe.MatchString(s) {
		return 0, fmt.Errorf("invalid duration %q", visible(s))
	}
	d, err := config.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 || d > max {
		return 0, fmt.Errorf("duration must be more than 0 and at most %s", fmtDur(max))
	}
	return d, nil
}

type chip struct {
	Label   string `json:"label"`
	Value   string `json:"value"`
	Default bool   `json:"default,omitempty"`
}

func chips(def, max time.Duration) []chip {
	var out []chip
	for _, d := range config.Chips(def, max) {
		out = append(out, chip{fmtDur(d), fmtDur(d), d == def})
	}
	return out
}

func approvalID(a store.Approval) string {
	h := sha256.Sum256([]byte(a.Project + "\x00" + a.Ref + "\x00" + a.Account))
	return base64.RawURLEncoding.EncodeToString(h[:12])
}

func spkiHash(spki []byte) string {
	h := sha256.Sum256(spki)
	return hex.EncodeToString(h[:])
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// --- state ---

type pendingView struct {
	refFields
	// Title names a request that has no project and ref to show: an admin
	// request or an SSH signature. Admin marks an owner's admin request.
	Title      string `json:"title,omitempty"`
	Admin      bool   `json:"admin,omitempty"`
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Action     string `json:"action,omitempty"`
	Reason     string `json:"reason"`
	Sensitive  bool   `json:"sensitive"`
	First      string `json:"first"`
	Last       string `json:"last"`
	Count      int    `json:"count"`
	Waiting    int    `json:"waiting"`
	Selected   bool   `json:"selected"`
	Truncated  bool   `json:"truncated,omitempty"`
	Unverified bool   `json:"unverified,omitempty"`
	// Origin names the remote machine that asked ("" for this host). Path is
	// the project without its remote:<name>: prefix, for remote rows only; the
	// raw key stays in Project, as signed.
	Origin string `json:"origin,omitempty"`
	Path   string `json:"path,omitempty"`
	// Facts are the broker's labelled description of an action, such as a
	// git tag to sign. Each renders on its own, apart from the reason.
	Facts []factView `json:"facts,omitempty"`
	// CF is a Cloudflare request's scope, group by group.
	CF *cfPendingView `json:"cf,omitempty"`
	// GH is a GitHub request's scope.
	GH *ghPendingView `json:"gh,omitempty"`
}

type factView struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

func factViews(fs []store.Fact) []factView {
	var out []factView
	for _, f := range fs {
		out = append(out, factView{visible(f.Label), visible(f.Value)})
	}
	return out
}

type itemView struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	Kind     string `json:"kind"`
	Mode     string `json:"mode"`
	Uses     int    `json:"uses,omitempty"`
	Max      string `json:"max"`
	Chips    []chip `json:"chips,omitempty"`
	Until    string `json:"until,omitempty"`
	UsesLeft int    `json:"usesLeft,omitempty"`
}

type presetView struct {
	Name  string   `json:"name"`
	Label string   `json:"label"`
	Items []string `json:"items"`
	Chips []chip   `json:"chips"`
}

type tierView struct {
	Max   string `json:"max"`
	Chips []chip `json:"chips"`
}

type unlockView struct {
	Arm     tierView     `json:"arm"`
	Open    tierView     `json:"open"`
	Items   []itemView   `json:"items"`
	Presets []presetView `json:"presets"`
}

type statusView struct {
	Arm      string     `json:"arm,omitempty"`
	Open     string     `json:"open,omitempty"`
	OpenSets []string   `json:"openSets"`
	Items    []itemView `json:"items"`
	// RemoteOpen holds each remote machine's open window, by remote name.
	RemoteOpen map[string]remoteOpenView `json:"remote_open,omitempty"`
}

type remoteOpenView struct {
	Until string   `json:"until"`
	Sets  []string `json:"sets"`
}

// originView is one configured remote machine; the page shows a tab for it.
type originView struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

type refView struct {
	ID         string    `json:"id"`
	Ref        string    `json:"ref"`
	Display    string    `json:"display"`
	ApprovedAt string    `json:"approvedAt"`
	Serve      serveView `json:"serve"`
}

// serveView says whether an approved ref is served right now. Served lists
// what holds it open (each must hold); Locked names what is missing. The
// page formats the times in local time.
type serveView struct {
	Served bool       `json:"served"`
	Holds  []holdView `json:"holds,omitempty"`
	Locked string     `json:"locked,omitempty"`
}

type holdView struct {
	What     string `json:"what"`
	Until    string `json:"until"`
	UsesLeft int    `json:"usesLeft,omitempty"`
}

// serveState applies the project-serving rules of policy.Decide to a
// standing approval: a ref of an op-ref item is served while that item is
// unlocked (window or budget mode, project listed); any other ref while the
// daily arm is on, unless its vault is sensitive.
func serveState(a store.Approval, items config.Items, names store.NameCache, snap grants.Status) serveView {
	r, err := manifest.ParseRef(a.Ref)
	if err != nil {
		return serveView{Locked: "reference cannot be parsed"}
	}
	for _, n := range sortedKeys(items.Items) {
		it := items.Items[n]
		ir, err := manifest.ParseRef(it.Ref)
		if it.Kind != "op-ref" || err != nil || ir.Vault != r.Vault || ir.Item != r.Item {
			continue
		}
		label := it.Label
		if label == "" {
			label = n
		}
		switch {
		case !policy.ProjectListed(it, a.Project):
			return serveView{Locked: label + " does not list this project"}
		case it.Mode == "per-use":
			return serveView{Locked: label + " needs a one-time approval for each use"}
		}
		until, ok := snap.Items[n]
		if !ok {
			return serveView{Locked: label + " locked"}
		}
		return serveView{Served: true, Holds: []holdView{{What: label, Until: stamp(until), UsesLeft: snap.Budgets[n]}}}
	}
	if names.SensitiveVaults[r.Vault] || slices.Contains(names.SensitiveUnknown, a.Account) {
		return serveView{Locked: "sensitive vault without an item"}
	}
	if snap.Arm.IsZero() {
		return serveView{Locked: "Daily arm off"}
	}
	return serveView{Served: true, Holds: []holdView{{What: "Daily arm", Until: stamp(snap.Arm)}}}
}

type projectView struct {
	Project string `json:"project"`
	// Origin and Path split a remote project key (remote:<name>:<path>);
	// Origin is "" for this host, where Path is the project itself.
	Origin string    `json:"origin,omitempty"`
	Path   string    `json:"path"`
	Refs   []refView `json:"refs"`
}

type eventView struct {
	Time     string `json:"time"`
	Type     string `json:"type"`
	Project  string `json:"project,omitempty"`
	Ref      string `json:"ref,omitempty"`
	Account  string `json:"account,omitempty"`
	Item     string `json:"item,omitempty"`
	Tier     string `json:"tier,omitempty"`
	Result   string `json:"result,omitempty"`
	Word     string `json:"word,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Duration string `json:"duration,omitempty"`
}

type passkeyView struct {
	ID            string          `json:"id"`
	Label         string          `json:"label"`
	Authenticator string          `json:"authenticator"`
	Created       string          `json:"created"`
	LastUsed      string          `json:"lastUsed,omitempty"`
	PRF           map[string]bool `json:"prf"`
	Wrap          string          `json:"wrap"`
}

type stateView struct {
	RPID       string `json:"rpId"`
	Enroll     bool   `json:"enroll"`
	RequirePRF bool   `json:"requirePrf"`
	// ApproveSettleMs is how long a changed approval stays on screen before
	// the page lets Approve or Return sign it (approve_settle).
	ApproveSettleMs int64           `json:"approveSettleMs"`
	PRF             map[string]bool `json:"prfEvidence"`
	Status          statusView      `json:"status"`
	Pending         []pendingView   `json:"pending"`
	Origins         []originView    `json:"origins"`
	Unlock          unlockView      `json:"unlock"`
	Approved        []projectView   `json:"approved"`
	Activity        []eventView     `json:"activity"`
	// ActivityCount is the number of decisions in the activity window;
	// Activity lists at most activityMax of them.
	ActivityCount int           `json:"activityCount"`
	Passkeys      []passkeyView `json:"passkeys"`
	// Cloudflare is nil, and absent from the JSON, when no minter is configured.
	Cloudflare *CFStateView `json:"cloudflare,omitempty"`
	// CFMissingMinters is outside Cloudflare so it shows when the config
	// has no minter left at all.
	CFMissingMinters []cfMissingMinterView `json:"cfMissingMinters,omitempty"`
	// GitHub is nil, and absent from the JSON, when GitHub has nothing to
	// show.
	GitHub *GHStateView `json:"github,omitempty"`
}

// sortedPending lists sensitive requests first, newest first within each.
func sortedPending(ps []store.Pending) []store.Pending {
	sort.SliceStable(ps, func(i, j int) bool {
		if ps[i].Sensitive != ps[j].Sensitive {
			return ps[i].Sensitive
		}
		// First, not Last: an agent re-requesting bumps Last, and rows
		// must not move under the owner's finger.
		if !ps[i].First.Equal(ps[j].First) {
			return ps[i].First.After(ps[j].First)
		}
		return ps[i].ID < ps[j].ID
	})
	return ps
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *server) state(w http.ResponseWriter, r *http.Request) {
	selected := r.URL.Query().Get("r")
	names := s.d.Store.Names()
	snap := s.d.Grants.Snapshot()
	tiers := s.d.Config.Tiers
	v := stateView{
		RPID: s.d.Verifier.RPID, RequirePRF: s.d.Config.RequirePRF,
		Status:  statusView{Arm: stamp(snap.Arm), Open: stamp(snap.Open), OpenSets: snap.OpenSets, Items: []itemView{}},
		Pending: []pendingView{}, Origins: []originView{}, Approved: []projectView{}, Activity: []eventView{}, Passkeys: []passkeyView{},
		Unlock: unlockView{
			Arm:   tierView{fmtDur(tiers["arm"].Max), chips(tiers["arm"].Default, tiers["arm"].Max)},
			Open:  tierView{fmtDur(tiers["open"].Max), chips(tiers["open"].Default, tiers["open"].Max)},
			Items: []itemView{}, Presets: []presetView{},
		},
	}
	for _, r := range s.d.Config.Remotes {
		v.Origins = append(v.Origins, originView{r.Name, visible(r.Label)})
	}
	if len(snap.RemoteOpen) > 0 {
		v.Status.RemoteOpen = map[string]remoteOpenView{}
		for name, o := range snap.RemoteOpen {
			v.Status.RemoteOpen[name] = remoteOpenView{stamp(o.Until), append([]string{}, o.Sets...)}
		}
	}
	v.ApproveSettleMs = (2 * time.Second).Milliseconds()
	if d := s.d.Config.ApproveSettle; d > 0 {
		v.ApproveSettleMs = d.Milliseconds()
	}
	ev := s.d.Store.PRFEvidence()
	v.PRF = map[string]bool{"ios": ev.IOS, "macos": ev.MacOS}

	for _, p := range sortedPending(s.d.Store.Pending()) {
		display := ""
		if p.Ref != "" {
			display = accountDisplay(p.Account, displayName(p.Account, p.Ref, names))
		}
		fields, cut := refText(p.Project, p.Ref, display)
		title, admin := pendingTitle(p, s.d.Items)
		pv := pendingView{
			refFields: fields, Title: title, Admin: admin,
			ID: p.ID, Kind: p.Kind, Action: visible(p.Action), Reason: visible(p.Reason), Sensitive: p.Sensitive, Facts: factViews(p.Facts),
			First: stamp(p.First), Last: stamp(p.Last), Count: p.Count, Waiting: p.Waiting,
			Selected:  selected != "" && p.ID == selected && cut == "",
			Truncated: cut != "", Unverified: p.Ref != "" && !p.VerifiedRef,
			Origin: p.Origin, Path: remotePath(fields.Project),
		}
		if p.Kind == store.KindCFScope || p.Kind == store.KindCFChange {
			pv.CF = s.cfPending(p)
		}
		if p.Kind == store.KindGHScope || p.Kind == store.KindGHChange {
			pv.GH = s.ghPending(p)
		}
		v.Pending = append(v.Pending, pv)
	}

	for _, n := range sortedKeys(s.d.Items.Items) {
		it := s.d.Items.Items[n]
		iv := itemView{Name: n, Label: it.Label, Kind: it.Kind, Mode: it.Mode, Uses: it.Uses, Max: fmtDur(it.Max)}
		if until, ok := snap.Items[n]; ok {
			st := iv
			st.Until, st.UsesLeft = stamp(until), snap.Budgets[n]
			v.Status.Items = append(v.Status.Items, st)
		}
		if it.Mode == "per-use" { // approved one use at a time, never as a window
			continue
		}
		iv.Chips = chips(it.Default, it.Max)
		v.Unlock.Items = append(v.Unlock.Items, iv)
	}
	for _, n := range sortedKeys(s.d.Items.Presets) {
		if pv, ok := s.presetView(s.d.Items.Presets[n]); ok {
			v.Unlock.Presets = append(v.Unlock.Presets, pv)
		}
	}

	byProject := map[string][]refView{}
	for _, a := range s.d.Store.Approvals() {
		byProject[a.Project] = append(byProject[a.Project], refView{approvalID(a), visible(a.Ref), visible(accountDisplay(a.Account, displayName(a.Account, a.Ref, names))), stamp(a.ApprovedAt),
			serveState(a, *s.d.Items, names, snap)})
	}
	for _, p := range sortedKeys(byProject) {
		refs := byProject[p]
		sort.Slice(refs, func(i, j int) bool { return refs[i].Ref < refs[j].Ref })
		origin, path := "", p
		if name := config.RemoteOfProject(p); name != "" {
			origin, path = name, remotePath(p)
		}
		v.Approved = append(v.Approved, projectView{visible(p), origin, visible(path), refs})
	}

	// Decisions and serves only: refusals any local agent can cause would
	// otherwise push them off the list.
	if events, err := s.d.Audit.ActivitySince(s.d.Clock.Now().Add(-activityWindow)); err == nil {
		v.ActivityCount = len(events)
		for i := len(events) - 1; i >= 0 && len(v.Activity) < activityMax; i-- {
			v.Activity = append(v.Activity, eventViewOf(events[i]))
		}
	}

	v.Cloudflare = s.cfState()
	v.CFMissingMinters = s.cfMissingMinters()
	v.GitHub = s.ghState()

	pks := s.d.Store.Passkeys()
	v.Enroll = len(pks) == 0
	if s.d.WrapState != nil {
		// The page and the require_prf gate read the same state.
		v.PRF = map[string]bool{"ios": false, "macos": false}
	}
	for _, p := range pks {
		view := WrapView{State: "none", PRF: p.PRF}
		if s.d.WrapState != nil {
			view = s.d.WrapState(p.ID)
			v.PRF["ios"] = v.PRF["ios"] || view.PRF["ios"]
			v.PRF["macos"] = v.PRF["macos"] || view.PRF["macos"]
		}
		prf := map[string]bool{}
		for k, ok := range view.PRF {
			prf[k] = ok
		}
		v.Passkeys = append(v.Passkeys, passkeyView{p.ID, visible(p.Label), p.Authenticator, stamp(p.Created), stamp(p.LastUsed), prf, view.State})
	}
	writeJSON(w, http.StatusOK, v)
}

func eventViewOf(e audit.Event) eventView {
	ev := eventView{
		Time: stamp(e.Time), Type: visible(e.Type), Project: visible(e.Project), Ref: visible(e.Ref), Account: visible(e.Account),
		Item: visible(e.Item), Tier: visible(e.Tier), Result: visible(e.Result), Word: visible(e.Word),
		Reason: visible(e.Reason), Detail: visible(e.Detail),
	}
	if e.Duration != 0 {
		ev.Duration = fmtDur(e.Duration)
	}
	return ev
}

// activity pages back through every decision (all rotated files), newest
// first. before is the previous page's next cursor; empty starts at now.
func (s *server) activity(w http.ResponseWriter, r *http.Request) {
	before := s.d.Clock.Now().Add(time.Minute)
	if c := r.URL.Query().Get("before"); c != "" {
		t, err := time.Parse(time.RFC3339Nano, c)
		if err != nil {
			apiError(w, http.StatusBadRequest, "bad cursor")
			return
		}
		before = t
	}
	events, more, err := s.d.Audit.ActivityBefore(before, historyPage)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "could not read the activity log")
		return
	}
	out := struct {
		Events []eventView `json:"events"`
		Next   string      `json:"next"`
	}{Events: []eventView{}}
	for i := len(events) - 1; i >= 0; i-- {
		out.Events = append(out.Events, eventViewOf(events[i]))
	}
	if more {
		out.Next = events[0].Time.UTC().Format(time.RFC3339Nano)
	}
	writeJSON(w, http.StatusOK, out)
}

// pendingTitle names rows that have no project and ref to show: admin
// requests from their signed payload, SSH and git signatures from the item.
func pendingTitle(p store.Pending, items *config.Items) (string, bool) {
	if p.Admin != nil {
		var a approve.Payload
		if err := json.Unmarshal(p.Admin.Payload, &a); err != nil {
			return "Admin request", true
		}
		return visible(adminTitle(a, items)), true
	}
	if p.Kind == store.KindGHChange && p.GHNoProject {
		// Its project key is only the caller's host or remote name.
		return "No project", false
	}
	if group, ok := strings.CutPrefix(p.Action, "ssh-sign "); ok && p.Project == "" && p.Ref == "" {
		return visible("SSH sign · " + group), false
	}
	if item, ok := strings.CutPrefix(p.Action, "git-sign "); ok && p.Project == "" && p.Ref == "" {
		// The tag itself is in the row's facts, built by the broker from
		// the data to be signed; the reason is only the client's claim.
		return visible("Git tag signature · " + item), false
	}
	if name, ok := strings.CutPrefix(p.Action, "unlock "); ok && p.Kind == store.KindUnlock {
		if name == "arm" {
			return "Unlock · daily arm", false
		}
		return visible("Unlock · " + name), false
	}
	return "", false
}

func adminTitle(a approve.Payload, items *config.Items) string {
	if a.Via == approve.ViaDeploySSH {
		return adminTitleOf(a, items) + " · via deploy SSH"
	}
	return adminTitleOf(a, items)
}

// adminTitleOf names an admin request. Key enrolment is titled by the kind of
// the item it targets, since ssh-new and ssh-import serve both SSH groups and
// git-sign items.
func adminTitleOf(a approve.Payload, items *config.Items) string {
	switch {
	case a.Install != nil:
		return "Install · " + a.Install.Commit[:min(7, len(a.Install.Commit))]
	case a.Config != nil:
		return "Config change · " + a.Config.File + ".toml"
	}
	op, rest, _ := strings.Cut(a.Admin, " ")
	args := strings.Fields(rest)
	switch {
	case op == "enroll-token" && len(args) == 2:
		return "Enrol token · " + args[0] + " / " + args[1]
	case op == "enroll-cf-minter" && len(args) == 1:
		return "Enrol Cloudflare minter · " + args[0]
	case op == "enroll-gh-minter" && len(args) == 1:
		return "Enrol GitHub minter · " + args[0]
	case op == "enroll-pushover":
		return "Enrol Pushover token"
	case (op == "ssh-import" || op == "ssh-new") && len(args) == 1:
		what := "SSH key"
		if items != nil && items.Items[args[0]].Kind == "git-sign" {
			what = "git signing key"
		}
		if op == "ssh-new" {
			return "New " + what + " · " + args[0]
		}
		return "Import " + what + " · " + args[0]
	case op == "enroll-code":
		return "Enrolment code"
	case op == "restart":
		return "Restart opgate"
	case op == "reload":
		return "Reload configuration"
	}
	return "Admin request · " + a.Action + " " + a.Admin
}

// presetView offers a preset only if every item in it can be window-unlocked.
// Its chips run up to the smallest item maximum.
func (s *server) presetView(p config.Preset) (presetView, bool) {
	if len(p.Items) == 0 {
		return presetView{}, false
	}
	var def, max time.Duration
	labels := []string{}
	for i, n := range p.Items {
		it, ok := s.d.Items.Items[n]
		if !ok || it.Mode == "per-use" {
			return presetView{}, false
		}
		if i == 0 || it.Max < max {
			max = it.Max
		}
		if i == 0 || it.Default < def {
			def = it.Default
		}
		labels = append(labels, it.Label)
	}
	return presetView{p.Name, p.Label, labels, chips(min(def, max), max)}, true
}

// --- begin ---

type openSel struct {
	Duration string   `json:"duration"`
	Sets     []string `json:"sets"`
}

type presetSel struct {
	Name     string `json:"name"`
	Duration string `json:"duration"`
}

// selection is what the owner ticked. IDs select server-side records; no
// project, ref or label text is taken from it.
type selection struct {
	Approve []string `json:"approve"`
	Arm     string   `json:"arm"`
	Open    *openSel `json:"open"`
	// RemoteOpen opens a window for each named remote machine, separate
	// from this host's (Open).
	RemoteOpen    map[string]*openSel `json:"remote_open"`
	Items         map[string]string   `json:"items"`
	Preset        *presetSel          `json:"preset"`
	Revoke        []string            `json:"revoke"`
	AddPasskey    string              `json:"addPasskey"`
	RemovePasskey string              `json:"removePasskey"`
	// CF approves Cloudflare rows, each with its mode and the digest the
	// page showed. CFRevoke removes projects' approved Cloudflare scopes.
	CF       map[string]cfSel `json:"cf"`
	CFRevoke []string         `json:"cfRevoke"`
	// GH and GHRevoke do the same for GitHub requests and scopes.
	GH       map[string]ghSel `json:"gh"`
	GHRevoke []string         `json:"ghRevoke"`
}

// line is one entry of the confirmation shown before the passkey prompt.
type line struct {
	Kind      string `json:"kind"`
	Sensitive bool   `json:"sensitive"`
	refFields
	Account    string     `json:"account,omitempty"`
	Operation  string     `json:"operation,omitempty"`
	Credential string     `json:"credential,omitempty"`
	SPKI       string     `json:"spki,omitempty"`
	Admin      *adminView `json:"admin,omitempty"`
	Unverified bool       `json:"unverified,omitempty"`
	Facts      []factView `json:"facts,omitempty"`
	// Origin is the label of the remote machine that asked, "" for this host.
	Origin string `json:"origin,omitempty"`
	// CF is the Cloudflare scope a line approves or revokes.
	CF *CFView `json:"cf,omitempty"`
	// GH is the GitHub scope a line approves or revokes.
	GH *GHView `json:"gh,omitempty"`
}

// adminView is a signed admin payload, field by field, every value passed
// through visibleBlock.
type adminView struct {
	Operation string `json:"operation,omitempty"`
	Via       string `json:"via,omitempty"`
	Commit    string `json:"commit,omitempty"`
	Subject   string `json:"subject,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	File      string `json:"file,omitempty"`
	DiffStat  string `json:"diffStat,omitempty"`
	Diff      string `json:"diff,omitempty"`
}

var kindOrder = map[string]int{"Unlock": 0, "Approve": 1, "Allow once": 2, "Revoke": 3, "Add passkey": 4, "Remove passkey": 5}

type badRequest struct{ msg string }

func (e badRequest) Error() string { return e.msg }

func bad(format string, a ...any) error { return badRequest{fmt.Sprintf(format, a...)} }

func uniq(ids []string, what string) error {
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			return bad("%s listed twice", what)
		}
		seen[id] = true
	}
	return nil
}

func (s *server) begin(w http.ResponseWriter, r *http.Request) {
	var sel selection
	if !decode(w, r, &sel, true) {
		return
	}
	rate := &s.beginRate
	if len(sel.Revoke) > 0 || len(sel.CFRevoke) > 0 || len(sel.GHRevoke) > 0 || sel.AddPasskey != "" || sel.RemovePasskey != "" {
		rate = &s.actionRate
	}
	if !rate.allow(s.d.Clock.Now()) {
		apiError(w, http.StatusTooManyRequests, "too many requests; wait a minute")
		return
	}
	p, extra, err := s.build(sel)
	if err != nil {
		var br badRequest
		if errors.As(err, &br) {
			apiError(w, http.StatusBadRequest, br.msg)
		} else {
			apiError(w, http.StatusInternalServerError, "could not build the approval")
		}
		return
	}
	summary, err := s.summarize(p, extra)
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.PRFRequested = needsSealed(p, extra) && len(s.d.PRFSalt) > 0
	challenge, stored, err := s.d.Challenges.Issue(p)
	if err != nil {
		apiError(w, http.StatusBadRequest, "the selection cannot be approved: "+err.Error())
		return
	}
	pks := s.d.Store.Passkeys()
	allow := make([]string, 0, len(pks))
	for _, pk := range pks {
		allow = append(allow, pk.ID)
	}
	resp := map[string]any{
		"challenge": challenge,
		"payload":   string(approve.Canonical(stored)),
		"summary":   summary,
		"allow":     allow,
		"expires":   stamp(stored.Exp),
		// Seconds the challenge has left, so the page times its renewal
		// without trusting its own clock against the server's.
		"ttl": int(stored.Exp.Sub(s.d.Clock.Now()) / time.Second),
	}
	if stored.PRFRequested {
		resp["prfSalt"] = base64.RawURLEncoding.EncodeToString(s.d.PRFSalt)
	}
	writeJSON(w, http.StatusOK, resp)
}

// buildExtra is server-side context for the summary: the records the payload
// names by ID.
type buildExtra struct {
	pending map[string]store.Pending
	newKey  *store.Passkey
	oldKey  *store.Passkey
	// cf and cfRevoke are the views of the Cloudflare rows approved, by row
	// ID, and of the scopes revoked, by project.
	cf       map[string]*CFView
	cfRevoke map[string]*CFView
	// gh and ghRevoke are the same for GitHub.
	gh       map[string]*GHView
	ghRevoke map[string]*GHView
}

// needsSealed: unlocking tiers or items, serving a sensitive request,
// verifying a deferred reference and an enrolment that writes sealed data
// need the seal open, so the assertion should carry PRF output.
func needsSealed(p approve.Payload, x buildExtra) bool {
	// A Cloudflare or GitHub approval reads the sealed minter.
	if p.Unlock != nil || len(p.CF) > 0 || len(p.GH) > 0 || (p.Action == "admin" && approve.AdminNeedsSeal(p.Admin)) {
		return true
	}
	// Revoking a stored-mode scope deletes its item with the vault's
	// service account, read through the seal.
	for _, v := range x.cfRevoke {
		if v != nil && v.Mode == "stored" {
			return true
		}
	}
	for _, id := range append(append([]string{}, p.Pending...), p.Once...) {
		if row := x.pending[id]; row.Sensitive || (row.Ref != "" && !row.VerifiedRef) {
			return true
		}
	}
	return false
}

func (s *server) build(sel selection) (approve.Payload, buildExtra, error) {
	x := buildExtra{pending: map[string]store.Pending{}, cf: map[string]*CFView{}, cfRevoke: map[string]*CFView{},
		gh: map[string]*GHView{}, ghRevoke: map[string]*GHView{}}
	now := s.d.Clock.Now()
	general := len(sel.Approve) > 0 || sel.Arm != "" || sel.Open != nil || len(sel.RemoteOpen) > 0 || len(sel.Items) > 0 || sel.Preset != nil || len(sel.CF) > 0 || len(sel.GH) > 0
	revoke := len(sel.Revoke) > 0 || len(sel.CFRevoke) > 0 || len(sel.GHRevoke) > 0
	groups := 0
	for _, on := range []bool{general, revoke, sel.AddPasskey != "", sel.RemovePasskey != ""} {
		if on {
			groups++
		}
	}
	switch {
	case groups == 0:
		return approve.Payload{}, x, bad("nothing selected")
	case groups > 1:
		return approve.Payload{}, x, bad("revoke and passkey changes are approved on their own")
	}

	switch {
	case revoke:
		if err := uniq(sel.Revoke, "approval"); err != nil {
			return approve.Payload{}, x, err
		}
		byID := map[string]store.Approval{}
		for _, a := range s.d.Store.Approvals() {
			byID[approvalID(a)] = a
		}
		p := approve.Payload{Action: "revoke"}
		for _, id := range sel.Revoke {
			a, ok := byID[id]
			if !ok {
				return approve.Payload{}, x, bad("an approval no longer exists; reload")
			}
			p.Approvals = append(p.Approvals, a)
		}
		if err := s.buildCFRevoke(sel.CFRevoke, &p, &x); err != nil {
			return approve.Payload{}, x, err
		}
		if err := s.buildGHRevoke(sel.GHRevoke, &p, &x); err != nil {
			return approve.Payload{}, x, err
		}
		return p, x, nil

	case sel.AddPasskey != "":
		s.mu.Lock()
		s.sweepLocked(now)
		h, ok := s.held[sel.AddPasskey]
		s.mu.Unlock()
		if !ok {
			return approve.Payload{}, x, bad("the new passkey's registration expired; add it again")
		}
		pk := h.pk
		x.newKey = &pk
		return approve.Payload{Action: "add-passkey", NewPasskey: &approve.NewPasskey{ID: pk.ID, SPKISHA256: spkiHash(pk.PublicKeySPKI)}}, x, nil

	case sel.RemovePasskey != "":
		pks := s.d.Store.Passkeys()
		i := slices.IndexFunc(pks, func(p store.Passkey) bool { return p.ID == sel.RemovePasskey })
		if i < 0 {
			return approve.Payload{}, x, bad("the passkey no longer exists; reload")
		}
		if len(pks) == 1 {
			return approve.Payload{}, x, bad("the last passkey cannot be removed; add another first")
		}
		x.oldKey = &pks[i]
		return approve.Payload{Action: "admin", Admin: removePrefix + pks[i].ID}, x, nil
	}

	// Pending approvals and unlocks are combined into one payload.
	if err := uniq(sel.Approve, "a request"); err != nil {
		return approve.Payload{}, x, err
	}
	for _, p := range s.d.Store.Pending() {
		x.pending[p.ID] = p
	}
	var p approve.Payload
	requested := map[string]time.Duration{}
	for _, id := range sel.Approve {
		pe, ok := x.pending[id]
		if !ok {
			return approve.Payload{}, x, bad("a request is no longer pending; reload")
		}
		if pe.Kind == store.KindCFScope || pe.Kind == store.KindCFChange {
			return approve.Payload{}, x, bad("approve a Cloudflare request with its mode or hours")
		}
		if pe.Kind == store.KindGHScope || pe.Kind == store.KindGHChange {
			return approve.Payload{}, x, bad("approve a GitHub request with its scope or hours")
		}
		if pe.Admin != nil {
			if s.d.AdminPayload == nil {
				return approve.Payload{}, x, bad("admin request unavailable")
			}
			admin, ok := s.d.AdminPayload(id)
			if !ok {
				return approve.Payload{}, x, bad("admin request is no longer pending")
			}
			if len(sel.Approve) != 1 || sel.Arm != "" || sel.Open != nil || len(sel.RemoteOpen) > 0 || len(sel.Items) > 0 || sel.Preset != nil || len(sel.CF) > 0 || len(sel.GH) > 0 {
				return approve.Payload{}, x, bad("approve an admin request on its own")
			}
			admin.Once = []string{id}
			return admin, x, nil
		}
		if pe.Kind == store.KindUnlock {
			// An unlock request is answered by unlocking its item, at the
			// item's default duration unless the owner chose one. The row
			// clears when the unlock applies, so it is not in the payload:
			// the signed summary shows the unlock itself.
			name := strings.TrimPrefix(pe.Action, "unlock ")
			if name == "arm" {
				requested[name] = s.d.Config.Tiers["arm"].Default
				continue
			}
			it, ok := s.d.Items.Items[name]
			if !ok || it.Mode == "per-use" {
				return approve.Payload{}, x, bad("the requested item no longer exists or is per-use; deny the request")
			}
			requested[name] = it.Default
			continue
		}
		if pe.Kind == store.KindAction {
			p.Once = append(p.Once, id)
			if pe.Account != "" {
				if p.OnceTargets == nil {
					p.OnceTargets = map[string]store.Approval{}
				}
				p.OnceTargets[id] = store.Approval{Project: pe.Project, Ref: pe.Ref, Account: pe.Account}
			}
			continue
		}
		p.Approvals = append(p.Approvals, store.Approval{Project: pe.Project, Ref: pe.Ref, Account: pe.Account, ApprovedAt: now})
		p.Pending = append(p.Pending, id)
	}

	if err := s.buildCF(sel.CF, &p, &x); err != nil {
		return approve.Payload{}, x, err
	}
	if err := s.buildGH(sel.GH, &p, &x); err != nil {
		return approve.Payload{}, x, err
	}
	u, err := s.buildUnlock(sel, requested)
	if err != nil {
		return approve.Payload{}, x, err
	}
	p.Unlock = u
	switch {
	case len(p.Approvals) > 0 || len(p.CF) > 0 || len(p.GH) > 0:
		p.Action = "approve"
	case len(p.Once) > 0:
		p.Action = "once"
	case p.Unlock != nil:
		p.Action = "unlock"
	default:
		p.Action = "deny"
	}
	return p, x, nil
}

// buildUnlock turns the owner's unlock choices into a grant. requested holds
// the default duration of each item, or of the daily arm ("arm"), that an
// approved unlock request names; an explicit choice, or a preset that covers
// the item, wins.
func (s *server) buildUnlock(sel selection, requested map[string]time.Duration) (*grants.Unlock, error) {
	u := grants.Unlock{Items: map[string]time.Duration{}}
	tiers := s.d.Config.Tiers
	var err error
	if sel.Arm != "" {
		if u.Arm, err = parseDur(sel.Arm, tiers["arm"].Max); err != nil {
			return nil, bad("daily arm: %v", err)
		}
	}
	open := func(o *openSel) (time.Duration, []string, error) {
		if o == nil {
			return 0, nil, bad("open access: choose a duration and sets")
		}
		d, err := parseDur(o.Duration, tiers["open"].Max)
		if err != nil {
			return 0, nil, bad("open access: %v", err)
		}
		if len(o.Sets) == 0 {
			return 0, nil, bad("open access: choose shared, project or both")
		}
		var sets []string
		for _, set := range o.Sets {
			if set != "shared" && set != "project" {
				return 0, nil, bad("open access: unknown set")
			}
			if !slices.Contains(sets, set) {
				sets = append(sets, set)
			}
		}
		return d, sets, nil
	}
	if sel.Open != nil {
		if u.Open, u.OpenSets, err = open(sel.Open); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedKeys(sel.RemoteOpen) {
		if !slices.ContainsFunc(s.d.Config.Remotes, func(r config.Remote) bool { return r.Name == name }) {
			return nil, bad("open access: unknown remote machine")
		}
		d, sets, err := open(sel.RemoteOpen[name])
		if err != nil {
			return nil, err
		}
		if u.RemoteOpen == nil {
			u.RemoteOpen = map[string]grants.OpenSel{}
		}
		u.RemoteOpen[name] = grants.OpenSel{Duration: d, Sets: sets}
	}
	item := func(name, dur string) error {
		it, ok := s.d.Items.Items[name]
		if !ok {
			return bad("unknown item")
		}
		if it.Mode == "per-use" {
			return bad("%s is approved one use at a time", it.Label)
		}
		d, err := parseDur(dur, it.Max)
		if err != nil {
			return bad("%s: %v", it.Label, err)
		}
		u.Items[name] = d
		return nil
	}
	if ps := sel.Preset; ps != nil {
		pr, ok := s.d.Items.Presets[ps.Name]
		if !ok {
			return nil, bad("unknown preset")
		}
		for _, n := range pr.Items {
			if _, chosen := sel.Items[n]; chosen {
				continue // an explicit choice for the item wins
			}
			if err := item(n, ps.Duration); err != nil {
				return nil, err
			}
		}
	}
	for _, name := range sortedKeys(sel.Items) {
		if err := item(name, sel.Items[name]); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedKeys(requested) {
		if name == "arm" {
			if u.Arm == 0 {
				u.Arm = requested[name]
			}
			continue
		}
		if _, set := u.Items[name]; !set {
			u.Items[name] = requested[name]
		}
	}
	if u.Arm == 0 && u.Open == 0 && len(u.RemoteOpen) == 0 && len(u.Items) == 0 {
		return nil, nil
	}
	return &u, nil
}

// summarize describes the stored payload, not the selection, so what the
// owner reads is what the challenge covers.
func (s *server) summarize(p approve.Payload, x buildExtra) ([]line, error) {
	out := []line{}
	var err error
	if p.Install != nil || p.Config != nil || (p.Action == "admin" && x.oldKey == nil) {
		// Labelled fields, with the diff and diff stat as real lines: the diff
		// is the owner's only view of a config change, so it must read like a
		// diff, with every hidden or control character shown as a marker.
		v := &adminView{Operation: visibleBlock(p.Admin)}
		if p.Via == approve.ViaDeploySSH {
			v.Via = "deploy SSH" // an agent can drive this path; the owner should know
		}
		if i := p.Install; i != nil {
			v.Commit, v.Subject, v.SHA256, v.DiffStat = visibleBlock(i.Commit), visibleBlock(i.Subject), visibleBlock(i.SHA256), visibleBlock(i.DiffStat)
		}
		if c := p.Config; c != nil {
			v.File, v.SHA256, v.Diff = visibleBlock(c.File), visibleBlock(c.NewSHA256), visibleBlock(c.Diff)
		}
		return []line{{Kind: "Admin approval", Sensitive: true, Admin: v}}, nil
	}
	add := func(kind string, sensitive bool, project, ref, display string) *line {
		if err != nil {
			return nil
		}
		fields, cut := refText(project, ref, display)
		if cut != "" {
			err = bad("cannot display %s", cut)
			return nil
		}
		out = append(out, line{Kind: kind, Sensitive: sensitive, refFields: fields})
		return &out[len(out)-1]
	}
	addPasskey := func(kind, credential, spki string, pk *store.Passkey) {
		if len(credential) > credentialDisplayMax {
			err = bad("cannot display credential ID")
			return
		}
		if spki != "" && len(spki) != hex.EncodedLen(sha256.Size) {
			err = bad("cannot display SPKI fingerprint")
			return
		}
		display, _ := renderVisible(pk.Label+" ("+pk.Authenticator+")", 0, nameMax, false)
		out = append(out, line{
			Kind: kind, Sensitive: true, refFields: refFields{Display: display},
			Credential: credential, SPKI: spki,
		})
	}
	names := s.d.Store.Names()
	if u := p.Unlock; u != nil {
		if u.Arm > 0 {
			add("Unlock", false, "", "", "Daily arm for "+fmtDur(u.Arm))
		}
		if u.Open > 0 {
			sets := append([]string{}, u.OpenSets...)
			sort.Strings(sets)
			add("Unlock", false, "", "", "Open access ("+strings.Join(sets, " and ")+") for "+fmtDur(u.Open))
		}
		for _, name := range sortedKeys(u.RemoteOpen) {
			o := u.RemoteOpen[name]
			label := name
			for _, r := range s.d.Config.Remotes {
				if r.Name == name {
					label = r.Label
				}
			}
			sets := append([]string{}, o.Sets...)
			sort.Strings(sets)
			add("Unlock", false, "", "", "Open access for "+label+" ("+strings.Join(sets, " and ")+") for "+fmtDur(o.Duration))
		}
		for _, k := range sortedKeys(u.Items) {
			it := s.d.Items.Items[k]
			t := "For " + fmtDur(u.Items[k])
			if it.Mode == "budget" {
				t += fmt.Sprintf(", %d uses", it.Uses)
			}
			add("Unlock", true, "", k, t+" · "+it.Label)
		}
	}
	pendingRefs := map[store.Approval]store.Pending{}
	for _, id := range p.Pending {
		pe := x.pending[id]
		pendingRefs[store.Approval{Project: pe.Project, Ref: pe.Ref, Account: pe.Account}] = pe
	}
	kind := "Approve"
	if p.Action == "revoke" {
		kind = "Revoke"
	}
	for _, a := range p.Approvals {
		pe := pendingRefs[store.Approval{Project: a.Project, Ref: a.Ref, Account: a.Account}]
		if row := add(kind, pe.Sensitive, a.Project, a.Ref, displayName(a.Account, a.Ref, names)); row != nil {
			row.Unverified = pe.Ref != "" && !pe.VerifiedRef
			row.Origin = s.originLabel(config.RemoteOfProject(a.Project))
			var cut bool
			row.Account, cut = renderVisible(a.Account, 0, 64, true)
			if cut {
				return nil, bad("cannot display account")
			}
		}
	}
	for _, id := range p.Once {
		pe := x.pending[id]
		name := ""
		if pe.Ref != "" {
			name = displayName(pe.Account, pe.Ref, names)
		}
		if row := add("Allow once", pe.Sensitive, pe.Project, pe.Ref, name); row != nil {
			row.Unverified = pe.Ref != "" && !pe.VerifiedRef
			row.Origin = s.originLabel(pe.Origin)
			var cut bool
			row.Account, cut = renderVisible(pe.Account, 0, 64, true)
			if cut {
				return nil, bad("cannot display account")
			}
			operation := pe.Action
			if pe.Ref != "" {
				operation = strings.TrimSuffix(operation, " "+pe.Ref)
			}
			row.Operation, cut = renderVisible(operation, 0, refMax, true)
			if cut {
				return nil, bad("cannot display operation")
			}
			// A one-time signature names what it signs here too, not only
			// on the row: the owner confirms the tag, not just the item.
			row.Facts = factViews(pe.Facts)
		}
	}
	for _, d := range p.CF {
		pe := x.pending[d.ID]
		if row := add("Approve", true, pe.Project, "", ""); row != nil {
			row.Origin = s.originLabel(pe.Origin)
			row.CF = x.cf[d.ID]
		}
	}
	for _, project := range p.CFRevoke {
		if row := add("Revoke", true, project, "", ""); row != nil {
			row.Origin = s.originLabel(config.RemoteOfProject(project))
			row.CF = x.cfRevoke[project]
		}
	}
	for _, d := range p.GH {
		pe := x.pending[d.ID]
		if row := add("Approve", true, pe.Project, "", ""); row != nil {
			row.Origin = s.originLabel(pe.Origin)
			row.GH = x.gh[d.ID]
		}
	}
	for _, project := range p.GHRevoke {
		if row := add("Revoke", true, project, "", ""); row != nil {
			row.Origin = s.originLabel(config.RemoteOfProject(project))
			row.GH = x.ghRevoke[project]
		}
	}
	if n := p.NewPasskey; n != nil && x.newKey != nil {
		addPasskey("Add passkey", n.ID, n.SPKISHA256, x.newKey)
	}
	if k := x.oldKey; k != nil {
		addPasskey("Remove passkey", k.ID, "", k)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Sensitive != out[j].Sensitive {
			return out[i].Sensitive
		}
		return kindOrder[out[i].Kind] < kindOrder[out[j].Kind]
	})
	return out, err
}

// --- finish ---

type finishReq struct {
	ID                string  `json:"id"`
	ClientDataJSON    string  `json:"clientDataJSON"`
	AuthenticatorData string  `json:"authenticatorData"`
	Signature         string  `json:"signature"`
	PRF               *string `json:"prf"`
}

func unb64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func (s *server) finish(w http.ResponseWriter, r *http.Request) {
	var req finishReq
	start := arrival(r)
	// Not strict: other fields are ignored, never read. What runs comes
	// from the challenge table alone.
	if !decode(w, r, &req, false) {
		return
	}
	cd, err1 := unb64(req.ClientDataJSON)
	ad, err2 := unb64(req.AuthenticatorData)
	sig, err3 := unb64(req.Signature)
	if err1 != nil || err2 != nil || err3 != nil {
		apiError(w, http.StatusBadRequest, "malformed assertion")
		return
	}
	var prf []byte
	if req.PRF != nil && *req.PRF != "" {
		b, err := unb64(*req.PRF)
		if err != nil || len(b) == 0 || len(b) > prfMax {
			apiError(w, http.StatusBadRequest, "malformed PRF output")
			return
		}
		prf = b
	}
	pks := s.d.Store.Passkeys()
	i := slices.IndexFunc(pks, func(p store.Passkey) bool { return p.ID == req.ID })
	if i < 0 {
		s.audit(audit.Event{Type: "web-approve", Result: "refused", Detail: "unknown passkey"})
		apiError(w, http.StatusForbidden, "this passkey is not registered")
		return
	}
	pk := pks[i]
	// Verify before Take: a junk assertion must not consume the challenge.
	challenge, _, err := s.d.Verifier.VerifyAssertion(pk, cd, ad, sig)
	if err != nil {
		s.audit(audit.Event{Type: "web-approve", Result: "refused", Passkey: pk.ID, Detail: visible(err.Error())})
		apiError(w, http.StatusForbidden, "the passkey assertion did not verify")
		return
	}
	if !s.decisionMu.LockBy(start.Add(AdmissionMax)) {
		apiError(w, http.StatusServiceUnavailable, "another approval is still running; nothing was changed; try again")
		return
	}
	defer s.decisionMu.Unlock()
	// The signer may have been removed or replaced while this request waited
	// for the decision lock; the check above is stale by then.
	if !registered(s.d.Store.Passkeys(), pk) {
		s.audit(audit.Event{Type: "web-approve", Result: "refused", Passkey: pk.ID, Detail: "passkey removed while waiting"})
		apiError(w, http.StatusForbidden, "this passkey is not registered")
		return
	}
	p, err := s.d.Challenges.Take(challenge)
	if err != nil {
		s.audit(audit.Event{Type: "web-approve", Result: "refused", Passkey: pk.ID, Detail: visible(err.Error())})
		apiError(w, http.StatusConflict, "this approval expired or was already used; start again")
		return
	}
	if p.Action == "add-passkey" {
		if err := s.storeNewPasskey(pk, p); err != nil {
			s.audit(audit.Event{Type: "passkey-add", Result: "failed", Passkey: pk.ID, Detail: visible(err.Error())})
			apiError(w, http.StatusConflict, err.Error())
			return
		}
		s.audit(audit.Event{Type: "passkey-add", Result: "ok", Passkey: pk.ID, Detail: "added " + p.NewPasskey.ID})
		_ = s.d.Store.RecordUse(pk.ID, s.d.Clock.Now())
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	detail := describe(p)
	if err := s.d.Apply(start, p, pk, prf, approve.Platform(r.UserAgent())); err != nil {
		s.audit(audit.Event{Type: "web-approve", Result: "failed", Passkey: pk.ID, Detail: visible(detail + ": " + err.Error())})
		var verification *RefVerificationError
		if errors.As(err, &verification) {
			msg := "Approval refused."
			if len(verification.IDs) > 0 {
				msg += " 1Password has no such item or field for the listed requests."
			}
			if len(verification.Unchecked) > 0 {
				msg += " Could not reach 1Password; nothing was changed for the other listed requests."
			}
			if len(verification.NonCanonical) > 0 {
				msg += " Some references are not in canonical form; request them again."
			}
			if verification.Unlocked {
				msg += " The selected unlock was applied."
			}
			writeJSON(w, http.StatusConflict, map[string]any{"error": msg,
				"failedRequestIds": nonNil(verification.IDs), "uncheckedRequestIds": nonNil(verification.Unchecked),
				"noncanonicalRequestIds": nonNil(verification.NonCanonical)})
			return
		}
		var refusal *ApplyRefusal
		if errors.As(err, &refusal) {
			apiError(w, http.StatusConflict, "Approval not applied: "+visible(refusal.Message())+".")
			return
		}
		apiError(w, http.StatusInternalServerError, "approved, but applying it failed: "+visible(err.Error()))
		return
	}
	s.audit(audit.Event{Type: "web-approve", Result: "ok", Passkey: pk.ID, Detail: detail})
	// Shown on the page as "used"; a failed write changes nothing decided.
	_ = s.d.Store.RecordUse(pk.ID, s.d.Clock.Now())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func nonNil(ids []string) []string {
	if ids == nil {
		return []string{}
	}
	return ids
}

func describe(p approve.Payload) string {
	parts := []string{p.Action}
	for _, c := range []struct {
		n    int
		name string
	}{{len(p.Approvals), "approvals"}, {len(p.Once), "once"}} {
		if c.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c.n, c.name))
		}
	}
	if p.Unlock != nil {
		parts = append(parts, "unlock")
	}
	return strings.Join(parts, ", ")
}

// storeNewPasskey adds the held credential whose ID and SPKI hash both match
// the signed NewPasskey. Matching on both matters: anyone who can reach the
// page can hold a second registration under the same credential ID with a
// key of their own.
func (s *server) storeNewPasskey(signer store.Passkey, p approve.Payload) error {
	now := s.d.Clock.Now()
	s.mu.Lock()
	s.sweepLocked(now)
	var found *heldCred
	key := ""
	for k, h := range s.held {
		if h.pk.ID == p.NewPasskey.ID && spkiHash(h.pk.PublicKeySPKI) == p.NewPasskey.SPKISHA256 {
			found, key = &h, k
			break
		}
	}
	s.mu.Unlock()
	if found == nil {
		return errors.New("the new passkey's registration expired; add it again")
	}
	var err error
	if s.d.AddPasskey != nil {
		err = s.d.AddPasskey(signer, found.pk)
	} else {
		err = s.d.Store.AddPasskey(found.pk)
	}
	if err == nil {
		s.mu.Lock()
		delete(s.held, key)
		s.mu.Unlock()
	}
	return err
}

// registered reports whether pk is still registered with the same public key.
func registered(pks []store.Passkey, pk store.Passkey) bool {
	return slices.ContainsFunc(pks, func(x store.Passkey) bool {
		return x.ID == pk.ID && bytes.Equal(x.PublicKeySPKI, pk.PublicKeySPKI)
	})
}

// --- deny and lock ---

func (s *server) deny(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []json.RawMessage `json:"ids"`
	}
	var ids, samples []string
	omitted := 0
	countAvailable := true
	result := "failed"
	defer func() {
		logIDs := ids
		if result == "failed" {
			logIDs = samples
		}
		encoded, _ := json.Marshal(logIDs)
		detail := "ids: " + string(encoded)
		if result == "failed" {
			if countAvailable {
				detail += fmt.Sprintf("; omitted/invalid: %d", omitted)
			} else {
				detail += "; omitted/invalid: count unavailable"
			}
		}
		s.audit(audit.Event{Type: "web-deny", Result: result, Detail: detail})
	}()
	if !decode(w, r, &req, true) {
		// Strict decoding may reject the body before it can populate req.IDs.
		countAvailable = false
		return
	}
	if !s.decisionMu.LockBy(arrival(r).Add(AdmissionMax)) {
		apiError(w, http.StatusServiceUnavailable, "another approval is still running; nothing was denied; try again")
		return
	}
	defer s.decisionMu.Unlock()
	live := map[string]bool{}
	for _, p := range s.d.Store.Pending() {
		live[p.ID] = true
	}
	seen := map[string]bool{}
	var invalid string
	for i, raw := range req.IDs {
		if i >= denyMax {
			omitted += len(req.IDs) - i
			break
		}
		var id *string
		if err := json.Unmarshal(raw, &id); err != nil || id == nil {
			omitted++
			invalid = "bad request body"
			continue
		}
		sample := (*id)[:min(len(*id), denyIDMax)]
		// Keep a valid UTF-8 prefix so JSON encoding cannot expand a split rune.
		for !utf8.ValidString(sample) {
			sample = sample[:len(sample)-1]
		}
		samples = append(samples, sample)
		switch {
		case seen[*id]:
			invalid = "a request listed twice"
		case *id == "" || !live[*id]:
			invalid = "a request is no longer pending; reload"
		default:
			ids = append(ids, *id)
			seen[*id] = true
			if sample == *id {
				continue
			}
		}
		omitted++
	}
	if len(req.IDs) < 1 || len(req.IDs) > denyMax {
		apiError(w, http.StatusBadRequest, "select 1 to 50 requests to deny")
		return
	}
	if invalid != "" {
		apiError(w, http.StatusBadRequest, invalid)
		return
	}
	if err := s.d.Deny(slices.Clone(ids)); err != nil {
		apiError(w, http.StatusInternalServerError, err.Error())
		return
	}
	result = "ok"
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) lock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind string `json:"kind"`
		What string `json:"what"`
	}
	if !decode(w, r, &req, true) {
		return
	}
	target := grants.Target{Kind: req.Kind, Name: req.What}
	if req.Kind == "" {
		target = grants.LockTarget(req.What)
	}
	ev := audit.Event{Type: "web-lock", Result: "ok"}
	switch target.Kind {
	case "all":
		if target.Name != "" {
			apiError(w, http.StatusBadRequest, "unknown lock target")
			return
		}
		ev.Tier = "all"
	case "tier":
		// "open:<name>" is a remote machine's open window.
		remote, isRemote := strings.CutPrefix(target.Name, "open:")
		known := isRemote && slices.ContainsFunc(s.d.Config.Remotes, func(r config.Remote) bool { return r.Name == remote })
		if target.Name != "arm" && target.Name != "open" && !known {
			apiError(w, http.StatusBadRequest, "unknown lock target")
			return
		}
		ev.Tier = target.Name
	case "item":
		if _, ok := s.d.Items.Items[target.Name]; !ok {
			apiError(w, http.StatusBadRequest, "unknown lock target")
			return
		}
		ev.Item = target.Name
	case "cf":
		s.lockCF(w, target.Name)
		return
	case "cf-change":
		s.lockCFChange(w, target.Name)
		return
	case "gh":
		s.lockGH(w, target.Name)
		return
	case "gh-change":
		s.lockGHChange(w, target.Name)
		return
	default:
		apiError(w, http.StatusBadRequest, "unknown lock target")
		return
	}
	if s.d.Lock != nil {
		if err := s.d.Lock(target); err != nil {
			apiError(w, http.StatusConflict, "lock target changed")
			return
		}
	} else {
		s.d.Grants.Lock(target)
	}
	s.audit(ev)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- registration ---

// sweepLocked drops expired registrations and held credentials. Caller holds s.mu.
func (s *server) sweepLocked(now time.Time) {
	for k, v := range s.regs {
		if !now.Before(v.exp) {
			delete(s.regs, k)
		}
	}
	for k, v := range s.held {
		if !now.Before(v.exp) {
			delete(s.held, k)
		}
	}
}

func (s *server) registerBegin(w http.ResponseWriter, r *http.Request) {
	if !s.regRate.allow(s.d.Clock.Now()) {
		apiError(w, http.StatusTooManyRequests, "too many requests; wait a minute")
		return
	}
	var req struct {
		EnrollCode string `json:"enrollCode"`
	}
	if !decode(w, r, &req, true) {
		return
	}
	pks := s.d.Store.Passkeys()
	enrol := len(pks) == 0
	// The first passkey needs the root-printed code. Later ones may register
	// here but are only stored after an existing passkey approves them, so
	// the code is neither needed nor consumed then.
	if enrol && (req.EnrollCode == "" || !s.d.EnrollCode(req.EnrollCode)) {
		s.audit(audit.Event{Type: "passkey-enroll", Result: "refused", Detail: "missing or wrong enrolment code"})
		apiError(w, http.StatusForbidden, "enter the enrolment code from opgate-admin enroll-code")
		return
	}
	ch, err := s.d.Challenges.IssueRegistration()
	if err != nil {
		apiError(w, http.StatusInternalServerError, "could not start registration")
		return
	}
	// A fresh user handle per registration, so a second passkey in the same
	// provider is added beside the first instead of replacing it.
	uid := make([]byte, 16)
	if _, err := rand.Read(uid); err != nil {
		apiError(w, http.StatusInternalServerError, "could not start registration")
		return
	}
	now := s.d.Clock.Now()
	s.mu.Lock()
	s.sweepLocked(now)
	if len(s.regs) >= regMax {
		s.mu.Unlock()
		apiError(w, http.StatusTooManyRequests, "too many registrations in progress")
		return
	}
	s.regs[ch] = regEntry{enrol: enrol, exp: now.Add(heldTTL)}
	s.mu.Unlock()
	exclude := make([]string, 0, len(pks))
	for _, p := range pks {
		exclude = append(exclude, p.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge": ch, "userId": base64.RawURLEncoding.EncodeToString(uid), "rpId": s.d.Verifier.RPID, "exclude": exclude,
	})
}

func (s *server) registerFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge         string `json:"challenge"`
		ID                string `json:"id"`
		Label             string `json:"label"`
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		PublicKey         string `json:"publicKey"`
		Alg               int    `json:"alg"`
	}
	if !decode(w, r, &req, true) {
		return
	}
	cd, err1 := unb64(req.ClientDataJSON)
	ad, err2 := unb64(req.AuthenticatorData)
	spki, err3 := unb64(req.PublicKey)
	if err1 != nil || err2 != nil || err3 != nil {
		apiError(w, http.StatusBadRequest, "malformed registration")
		return
	}
	now := s.d.Clock.Now()
	s.mu.Lock()
	s.sweepLocked(now)
	reg, ok := s.regs[req.Challenge]
	s.mu.Unlock()
	if !ok {
		apiError(w, http.StatusBadRequest, "registration expired; start again")
		return
	}
	// Verify, then consume: a bad registration leaves the challenge usable.
	pk, err := s.d.Verifier.VerifyRegistration(cd, ad, spki, req.Alg, req.Challenge, req.ID)
	if err != nil {
		apiError(w, http.StatusBadRequest, "registration did not verify")
		return
	}
	// VerifyRegistration returns the canonical unpadded encoding of the attested ID.
	if base64.RawURLEncoding.DecodedLen(len(pk.ID)) > credentialIDMax {
		apiError(w, http.StatusBadRequest, fmt.Sprintf("credential ID exceeds %d bytes", credentialIDMax))
		return
	}
	if err := s.d.Challenges.TakeRegistration(req.Challenge); err != nil {
		apiError(w, http.StatusBadRequest, "registration expired; start again")
		return
	}
	pk.Label, pk.Created = label(req.Label), now

	s.mu.Lock()
	delete(s.regs, req.Challenge)
	s.mu.Unlock()
	if reg.enrol {
		if err := s.d.Store.AddFirstPasskey(pk); err != nil {
			apiError(w, http.StatusInternalServerError, "could not store the passkey")
			return
		}
		s.audit(audit.Event{Type: "passkey-enroll", Result: "ok", Passkey: pk.ID})
		writeJSON(w, http.StatusOK, map[string]any{"registered": true})
		return
	}
	s.mu.Lock()
	if len(s.held) >= heldMax {
		s.mu.Unlock()
		apiError(w, http.StatusTooManyRequests, "too many new passkeys awaiting approval")
		return
	}
	s.held[req.Challenge] = heldCred{pk: pk, exp: now.Add(heldTTL)}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"held": true, "registration": req.Challenge,
		"newPasskey": map[string]string{"id": pk.ID, "spkiSha256": spkiHash(pk.PublicKeySPKI)},
	})
}

func accountDisplay(account, label string) string {
	if account == "" {
		return label
	}
	return "Account " + account + " · " + label
}
