package daemon

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// call sends one request without a manifest.
func (f *fixture) call(req rpc.Req) rpc.Resp {
	f.t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: f.sock, Net: "unix"})
	if err != nil {
		f.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	if err := peer.SendNoFD(c); err != nil {
		f.t.Fatal(err)
	}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		f.t.Fatal(err)
	}
	var resp rpc.Resp
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		f.t.Fatal(err)
	}
	return resp
}

func (f *fixture) addUnlockItems() {
	f.t.Helper()
	putFile(f.t, f.items, `[item.vault]
kind = "op-ref"
ref = "`+onceRef+`"
projects = ["*"]
default = "1h"
max = "2h"

[preset.deploy]
label = "Deploy"
items = ["vault"]

[item.prod]
kind = "op-ref"
ref = "op://`+testSensitive+`/dddddddddddddddddddddddddd/password"
mode = "per-use"
projects = ["*"]
default = "1h"
max = "1h"
`, 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		f.t.Fatal(err)
	}
}

func unlockReq(name, reason string) rpc.Req {
	return rpc.Req{Op: "request-unlock", Args: []string{name}, Reason: reason}
}

func (f *fixture) unlockRows() []store.Pending {
	var out []store.Pending
	for _, p := range f.b.store.Pending() {
		if p.Kind == store.KindUnlock {
			out = append(out, p)
		}
	}
	return out
}

func (f *fixture) remaining(name string) time.Duration {
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	exp := f.b.grants.Lease(grants.Item(name)).Expiry
	if exp.IsZero() {
		return 0
	}
	return time.Until(exp)
}

func TestRequestUnlockRefusals(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	for _, c := range []struct {
		name string
		req  rpc.Req
		word string
	}{
		{"no reason", unlockReq("vault", " "), "no_reason"},
		{"unknown item", unlockReq("missing", "deploy"), "not_found"},
		{"per-use item", unlockReq("prod", "deploy"), "unsupported"},
		{"no name", rpc.Req{Op: "request-unlock", Reason: "deploy"}, "unsupported"},
		{"two names", rpc.Req{Op: "request-unlock", Args: []string{"vault", "prod"}, Reason: "deploy"}, "unsupported"},
	} {
		if r := f.call(c.req); r.OK || r.Word != c.word {
			t.Errorf("%s: got ok=%v word=%q (%s), want %q", c.name, r.OK, r.Word, r.Detail, c.word)
		}
	}
	if rows := f.unlockRows(); len(rows) != 0 {
		t.Fatalf("refused requests queued rows: %+v", rows)
	}
}

func TestRequestUnlockApprovedAtDefaultClearsRow(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "run the deploy playbook"))
	if !r.OK || r.RequestID == "" || !strings.Contains(string(r.Out), "https://"+testHost+"/r/"+r.RequestID) {
		t.Fatalf("request = %+v", r)
	}
	again := f.call(unlockReq("vault", "still deploying"))
	if !again.OK || again.RequestID != r.RequestID {
		t.Fatalf("repeat request %q, want merged into %q", again.RequestID, r.RequestID)
	}
	rows := f.unlockRows()
	if len(rows) != 1 || rows[0].Action != "unlock vault" || rows[0].Reason != "still deploying" || !rows[0].Sensitive {
		t.Fatalf("rows = %+v", rows)
	}

	begin := f.page("/api/begin", map[string]any{"approve": []string{r.RequestID}})
	if begin.Code != 200 {
		t.Fatalf("begin: %d %s", begin.Code, begin.Body.String())
	}
	if body := begin.Body.String(); !strings.Contains(body, `"kind":"Unlock"`) || !strings.Contains(body, "For 1h") {
		t.Fatalf("summary does not show the unlock at the default duration: %s", body)
	}
	if w := f.finish(f.key(), begin, nil); w.Code != 200 {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if d := f.remaining("vault"); d < 59*time.Minute || d > time.Hour {
		t.Fatalf("vault unlocked for %v, want the 1h default", d)
	}
	if rows := f.unlockRows(); len(rows) != 0 {
		t.Fatalf("request not cleared by the unlock: %+v", rows)
	}
	if r := f.call(unlockReq("vault", "deploy")); !r.OK || r.RequestID != "" || !strings.Contains(string(r.Out), "already unlocked") {
		t.Fatalf("request while unlocked = %+v", r)
	}
}

func TestRequestUnlockOwnerDurationWins(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	f.approve(f.key(), map[string]any{"approve": []string{r.RequestID}, "items": map[string]string{"vault": "2h"}}, nil)
	if d := f.remaining("vault"); d < 119*time.Minute {
		t.Fatalf("vault unlocked for %v, want the owner's 2h", d)
	}
}

func TestRequestUnlockClearedByUnlockWithoutTicking(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	f.call(unlockReq("vault", "deploy"))
	f.approve(f.key(), map[string]any{"items": map[string]string{"vault": "30m"}}, nil)
	if rows := f.unlockRows(); len(rows) != 0 {
		t.Fatalf("an unlock of the item left its request: %+v", rows)
	}
}

func TestRequestUnlockDenyCoolsDown(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	if w := f.page("/api/deny", map[string]any{"ids": []string{r.RequestID}}); w.Code != 200 {
		t.Fatalf("deny: %d %s", w.Code, w.Body.String())
	}
	if rows := f.unlockRows(); len(rows) != 0 {
		t.Fatalf("deny left the row: %+v", rows)
	}
	if r := f.call(unlockReq("vault", "deploy")); r.OK || r.Word != "denied" {
		t.Fatalf("request after deny = %+v, want denied", r)
	}
}

func TestStatusListsEveryConfiguredItem(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(rpc.Req{Op: "status"})
	if !r.OK || r.ItemModes["vault"] != "window" || r.ItemModes["prod"] != "per-use" || r.ItemKinds["vault"] != "op-ref" {
		t.Fatalf("status = kinds %v modes %v", r.ItemKinds, r.ItemModes)
	}
}

func TestRequestUnlockPresetDurationWins(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	f.approve(f.key(), map[string]any{"approve": []string{r.RequestID}, "preset": map[string]string{"name": "deploy", "duration": "2h"}}, nil)
	if d := f.remaining("vault"); d < 119*time.Minute {
		t.Fatalf("vault unlocked for %v, want the preset's 2h", d)
	}
	if rows := f.unlockRows(); len(rows) != 0 {
		t.Fatalf("request not cleared: %+v", rows)
	}
}

func TestRequestUnlockTickedWithRefApproval(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	ref := <-f.request(testRef, 0)
	wantWord(t, ref, "not_approved")
	r := f.call(unlockReq("vault", "deploy"))
	f.approve(f.key(), map[string]any{"approve": []string{ref.RequestID, r.RequestID}, "arm": "1h"}, nil)
	if len(f.b.store.Pending()) != 0 || !f.b.store.IsApprovedAccount("/example", testRef, "example") {
		t.Fatalf("pending after a mixed approval: %+v", f.b.store.Pending())
	}
	if f.remaining("vault") == 0 {
		t.Fatal("vault not unlocked")
	}
}

func TestReloadDropsRequestsForUnrequestableItems(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	putFile(t, f.items, "", 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if rows := f.unlockRows(); len(rows) != 0 {
		t.Fatalf("request %s survived its item's removal: %+v", r.RequestID, rows)
	}
}

func TestUnlockRequestOnThePage(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	r := f.call(unlockReq("vault", "deploy"))
	req := httptest.NewRequest(http.MethodGet, "https://"+testHost+"/api/state", nil)
	req.RemoteAddr = "100.64.0.9:41000"
	w := httptest.NewRecorder()
	f.b.page.ServeHTTP(w, req)
	var st struct {
		Pending []struct{ ID, Kind, Title, Reason string }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Pending) != 1 || st.Pending[0].ID != r.RequestID || st.Pending[0].Kind != "unlock" ||
		st.Pending[0].Title != "Unlock · vault" || st.Pending[0].Reason != "deploy" {
		t.Fatalf("page pending = %+v", st.Pending)
	}
}

func TestUnlockRequestsOutsideProjectLimit(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 20; i++ {
		if _, err := f.b.store.AddPending(store.Pending{Kind: store.KindUnlock, Action: "unlock item" + string(rune('a'+i))}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.b.store.AddPending(store.Pending{Kind: store.KindAction, Action: "ssh-sign prod", Waiting: 1}); err != nil {
		t.Fatalf("20 unlock requests crowded out a per-use SSH signature: %v", err)
	}
}

func TestUnlockRequestNotificationsPerItem(t *testing.T) {
	f := newFixture(t)
	f.addUnlockItems()
	putFile(t, f.items, `[item.vault]
kind = "op-ref"
ref = "`+onceRef+`"
projects = ["*"]
default = "1h"
max = "2h"

[item.other]
kind = "op-ref"
ref = "op://`+testSensitive+`/eeeeeeeeeeeeeeeeeeeeeeeeee/password"
projects = ["*"]
default = "1h"
max = "1h"
`, 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	titles := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Method != http.MethodPost || r.Form.Get("token") == "" {
			http.NotFound(w, r)
			return
		}
		titles <- r.Form.Get("title")
		_, _ = w.Write([]byte(`{"status":1}`))
	}))
	defer srv.Close()
	f.b.mu.Lock()
	f.b.cfg.PushoverUser = "example"
	f.b.pusher = f.b.newPusher(f.b.cfg)
	f.b.pusher.Endpoint = srv.URL
	err := f.b.seal.PutAlways("pushover", []byte("example-token"))
	f.b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.call(unlockReq("vault", "deploy"))
	f.call(unlockReq("other", "deploy"))
	got := map[string]bool{}
	for len(got) < 2 {
		select {
		case title := <-titles:
			got[title] = true
		case <-time.After(3 * time.Second):
			t.Fatalf("notifications = %v, want one per item", got)
		}
	}
	if !got["opgate: unlock vault"] || !got["opgate: unlock other"] {
		t.Fatalf("titles = %v", got)
	}
}

func TestRefusalsCarryThePageLink(t *testing.T) {
	f := newFixture(t)
	queued := <-f.request(testRef, 0)
	if queued.PageURL != "https://"+testHost+"/r/"+queued.RequestID {
		t.Fatalf("queued request link = %q", queued.PageURL)
	}
	locked := f.call(rpc.Req{Op: "read", Args: []string{testRef}})
	if locked.Word != "locked" || locked.PageURL != "https://"+testHost {
		t.Fatalf("locked = %+v", locked)
	}
	if r := f.call(rpc.Req{Op: "status"}); r.PageURL != "https://"+testHost {
		t.Fatalf("status page = %q", r.PageURL)
	}
}

func TestRequestUnlockArm(t *testing.T) {
	f := newFixture(t)
	if r := f.call(unlockReq("open", "work")); r.Word != "unsupported" {
		t.Fatalf("open access request = %+v, want unsupported", r)
	}
	r := f.call(unlockReq("arm", "work on the webshop project"))
	if !r.OK || r.RequestID == "" {
		t.Fatalf("arm request = %+v", r)
	}
	begin := f.page("/api/begin", map[string]any{"approve": []string{r.RequestID}})
	if begin.Code != 200 || !strings.Contains(begin.Body.String(), "Daily arm for 10h") {
		t.Fatalf("begin: %d %s", begin.Code, begin.Body.String())
	}
	if w := f.finish(f.key(), begin, nil); w.Code != 200 {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	if !f.b.grants.Armed() || len(f.unlockRows()) != 0 {
		t.Fatalf("armed=%v rows=%+v", f.b.grants.Armed(), f.unlockRows())
	}
	if r := f.call(unlockReq("arm", "work")); !r.OK || !strings.Contains(string(r.Out), "already unlocked") {
		t.Fatalf("arm request while armed = %+v", r)
	}
}
