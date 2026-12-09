package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

type titledRow struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Admin   bool   `json:"admin"`
	Display string `json:"display"`
	Reason  string `json:"reason"`
	Project string `json:"project"`
}

func (e *env) adminRow(p approve.Payload) store.Pending {
	e.t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		e.t.Fatal(err)
	}
	what := p.Action
	if p.Admin != "" {
		what = p.Admin
	}
	return e.addPending(store.Pending{ID: fmt.Sprintf("adm%d", len(e.st.Pending())), Kind: store.KindAction, Action: what,
		Admin: &store.AdminApproval{Payload: raw, Expires: t0.Add(10 * time.Minute)}})
}

// Admin requests and ref-less agent actions are titled from their
// operation; no "name not resolved" display and no reason for admin rows.
func TestPendingTitlesFromOperation(t *testing.T) {
	e := newEnvWith(t, func(d *Deps) {
		d.Items.Items["tags"] = config.Item{Name: "tags", Kind: "git-sign", Storage: "sealed", Mode: "per-use"}
	})
	want := map[string]string{}
	for p, title := range map[*approve.Payload]string{
		{Action: "admin", Admin: "enroll-cf-minter main"}:                                                     "Enrol Cloudflare minter · main",
		{Action: "admin", Admin: "enroll-token example project"}:                                              "Enrol token · example / project",
		{Action: "admin", Admin: "enroll-token example project", Via: approve.ViaDeploySSH}:                   "Enrol token · example / project · via deploy SSH",
		{Action: "admin", Admin: "enroll-pushover"}:                                                           "Enrol Pushover token",
		{Action: "admin", Admin: "ssh-import deploy"}:                                                         "Import SSH key · deploy",
		{Action: "admin", Admin: "ssh-new deploy"}:                                                            "New SSH key · deploy",
		{Action: "admin", Admin: "ssh-new tags"}:                                                              "New git signing key · tags",
		{Action: "admin", Admin: "ssh-import tags"}:                                                           "Import git signing key · tags",
		{Action: "admin", Admin: "restart"}:                                                                   "Restart opgate",
		{Action: "admin", Admin: "reload"}:                                                                    "Reload configuration",
		{Action: "config", Config: &approve.ConfigChange{File: "opgate", NewSHA256: strings.Repeat("a", 64)}}: "Config change · opgate.toml",
		{Action: "config", Config: &approve.ConfigChange{File: "items", NewSHA256: strings.Repeat("a", 64)}}:  "Config change · items.toml",
		{Action: "install", Install: &approve.Install{Commit: "0123456789abcdef0123456789abcdef01234567", SHA256: strings.Repeat("b", 64)}}: "Install · 0123456",
	} {
		want[e.adminRow(*p).ID] = title
	}
	ssh := e.addPending(store.Pending{Kind: store.KindAction, Action: "ssh-sign deploy", Reason: "login to host", Sensitive: true})
	want[ssh.ID] = "SSH sign · deploy"
	agent := e.addPending(refPending("/p", ref(itemID, "password"), "needs it"))

	var s struct{ Pending []titledRow }
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &s)
	for _, p := range s.Pending {
		if p.ID == agent.ID {
			if p.Title != "" || p.Admin || p.Display == "" {
				t.Errorf("agent ref row: %+v", p)
			}
			continue
		}
		if p.Title != want[p.ID] {
			t.Errorf("%s: title %q, want %q", p.ID, p.Title, want[p.ID])
		}
		if p.Display != "" {
			t.Errorf("%s: display %q", p.ID, p.Display)
		}
		if isAdmin := p.ID != ssh.ID; p.Admin != isAdmin || (isAdmin && p.Reason != "") {
			t.Errorf("%s: admin=%v reason=%q", p.ID, p.Admin, p.Reason)
		}
	}
	if len(s.Pending) != len(want)+1 {
		t.Fatalf("%d rows", len(s.Pending))
	}
}

func (e *env) decision(at time.Time, detail string) {
	e.t.Helper()
	if err := e.au.Write(audit.Event{Time: at, Type: "deny", Result: "denied", Detail: detail}); err != nil {
		e.t.Fatal(err)
	}
}

// State carries the decisions of the last 3 days, newest first, capped, with
// the full count for the collapsed summary.
func TestStateActivityLastThreeDays(t *testing.T) {
	e := newEnv(t)
	e.decision(t0.Add(-73*time.Hour), "too old")
	for i := 0; i < activityMax+5; i++ {
		e.decision(t0.Add(-time.Duration(activityMax+5-i)*time.Minute), "recent")
	}
	var s struct {
		Activity      []eventView `json:"activity"`
		ActivityCount int         `json:"activityCount"`
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &s)
	if s.ActivityCount != activityMax+5 || len(s.Activity) != activityMax {
		t.Fatalf("count %d, listed %d", s.ActivityCount, len(s.Activity))
	}
	for _, ev := range s.Activity {
		if ev.Detail == "too old" {
			t.Fatal("event older than 3 days listed")
		}
	}
	if s.Activity[0].Time < s.Activity[1].Time {
		t.Fatal("not newest first")
	}
}

// The history view pages back through every decision, 100 at a time.
func TestActivityHistoryPages(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 250; i++ {
		e.decision(t0.Add(-time.Duration(250-i)*time.Hour), "e")
	}
	type page struct {
		Events []eventView `json:"events"`
		Next   string      `json:"next"`
	}
	seen, before := 0, ""
	for n := 0; ; n++ {
		var p page
		e.json(e.do(http.MethodGet, "/api/activity?before="+url.QueryEscape(before), nil), http.StatusOK, &p)
		if len(p.Events) > historyPage {
			t.Fatalf("page of %d", len(p.Events))
		}
		seen += len(p.Events)
		if p.Next == "" {
			break
		}
		before = p.Next
		if n > 3 {
			t.Fatal("paging does not end")
		}
	}
	if seen != 250 {
		t.Fatalf("paged %d events", seen)
	}
	if w := e.do(http.MethodGet, "/api/activity?before=yesterday", nil); w.Code != http.StatusBadRequest {
		t.Fatalf("bad cursor: %d", w.Code)
	}
	if w := e.do(http.MethodGet, "/activity", nil); w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("/activity: %d", w.Code)
	}
	e.node = "nodeSomeoneElse"
	for _, p := range []string{"/activity", "/api/activity"} {
		if w := e.do(http.MethodGet, p, nil); w.Code != http.StatusForbidden {
			t.Fatalf("%s from a foreign node: %d", p, w.Code)
		}
	}
}

// The page prefetches a challenge whenever the selection changes; ticking
// through a handful of rows in a minute must not hit the limit.
func TestBeginAllowsPrefetching(t *testing.T) {
	e := newEnv(t)
	e.withPasskey()
	for i := 0; i < 40; i++ {
		e.begin(map[string]any{"arm": "1h"})
	}
}

// Every element id app.js looks up exists in index.html, so a removed
// element (the old confirmation sheet) cannot leave a dead reference.
func TestStaticIDsResolve(t *testing.T) {
	js, err := os.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`\$\('([a-z0-9-]+)'\)`).FindAllStringSubmatch(string(js), -1) {
		if !strings.Contains(string(html), `id="`+m[1]+`"`) {
			t.Errorf("app.js uses #%s, which index.html lacks", m[1])
		}
	}
	for _, gone := range []string{"confirm", "confirm-go", "confirm-list", "review"} {
		if strings.Contains(string(html), `id="`+gone+`"`) || strings.Contains(string(js), `$('`+gone+`')`) {
			t.Errorf("removed element %q still referenced", gone)
		}
	}
}

func TestStateCarriesApproveSettle(t *testing.T) {
	e := newEnvWith(t, func(d *Deps) { d.Config.ApproveSettle = 3500 * time.Millisecond })
	var s struct {
		ApproveSettleMs int64 `json:"approveSettleMs"`
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &s)
	if s.ApproveSettleMs != 3500 {
		t.Fatalf("approveSettleMs %d", s.ApproveSettleMs)
	}
}

// Prefetching for the selection cannot use up the budget for owner-started
// actions (revoke, passkey changes), and begin reports the challenge's
// remaining life in seconds so the page does not trust its own clock.
func TestOwnerActionsHaveTheirOwnBeginBudget(t *testing.T) {
	e := newEnv(t)
	e.withPasskey()
	second := e.withPasskey()
	for i := 0; i < beginN; i++ {
		e.begin(map[string]any{"arm": "1h"})
	}
	if w := e.do(http.MethodPost, "/api/begin", map[string]any{"arm": "1h"}); w.Code != http.StatusTooManyRequests {
		t.Fatalf("prefetch past its budget: %d", w.Code)
	}
	var b struct {
		TTL int `json:"ttl"`
	}
	e.json(e.do(http.MethodPost, "/api/begin", map[string]any{"removePasskey": second.id()}), http.StatusOK, &b)
	if b.TTL < 100 || b.TTL > 120 {
		t.Fatalf("ttl %d", b.TTL)
	}
}

// A git signature's facts reach the page as labelled values, apart from the
// reason, with hidden characters marked.
func TestPendingFactsShownApartFromReason(t *testing.T) {
	e := newEnv(t)
	row := e.addPending(store.Pending{Kind: store.KindAction, Action: "git-sign tags", Reason: "client claim", Sensitive: true,
		Facts: []store.Fact{{Label: "Tag", Value: "v1.2.3"}, {Label: "Message", Value: "a‮b"}}})
	var s struct {
		Pending []struct {
			ID     string `json:"id"`
			Title  string `json:"title"`
			Reason string `json:"reason"`
			Facts  []struct{ Label, Value string }
		}
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &s)
	for _, p := range s.Pending {
		if p.ID != row.ID {
			continue
		}
		if p.Title != "Git tag signature · tags" || p.Reason != "client claim" || len(p.Facts) != 2 ||
			p.Facts[0].Label != "Tag" || p.Facts[0].Value != "v1.2.3" || strings.Contains(p.Facts[1].Value, "‮") {
			t.Fatalf("row %+v", p)
		}
		return
	}
	t.Fatal("row missing")
}
