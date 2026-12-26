package daemon

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/sshsig"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const exampleTag = "object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag v1.2.3\ntagger Example <dev@example.com> 1700000000 +0000\n\nRelease 1.2.3\n\nNotes.\n"

// addGitSign configures the git-sign item "tags" (plus an SSH group, so a
// wrong kind can be named) and enrols a new key for it. It returns the
// public key line ssh-new printed.
func (f *fixture) addGitSign() string {
	f.t.Helper()
	putFile(f.t, f.items, `[item.tags]
kind = "git-sign"
label = "Release tags"
storage = "sealed"

[item.deploy]
kind = "ssh-group"
mode = "per-use"
storage = "sealed"
default = "1h"
max = "1h"
`, 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		f.t.Fatal(err)
	}
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		f.t.Fatal(err)
	}
	r := f.b.enroll(AdminRequest{Op: "ssh-new", Args: []string{"tags"}}, func() AdminResponse { return AdminResponse{} })
	if r.Code != 0 || !strings.HasPrefix(r.Out, "ssh-ed25519 ") {
		f.t.Fatalf("ssh-new on a git-sign item: %+v", r)
	}
	if !f.b.seal.Has(sealedKeyName(f.b.items.Items["tags"])) {
		f.t.Fatal("git-sign key not sealed")
	}
	return strings.TrimSpace(r.Out)
}

func gitSignReq(item, pub, ns, payload string) rpc.Req {
	return rpc.Req{Op: "git-sign", Args: []string{item, pub, ns}, Stdin: []byte(payload), Wait: time.Minute, Reason: "https://git.example.com/example/repo.git"}
}

// dialGitSign sends a git-sign request on a connection the test controls.
func (f *fixture) dialGitSign(req rpc.Req) *net.UnixConn {
	f.t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: f.sock, Net: "unix"})
	if err != nil {
		f.t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(8 * time.Second))
	if err := peer.SendNoFD(c); err != nil {
		f.t.Fatal(err)
	}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *fixture) gitSignAsync(req rpc.Req) <-chan rpc.Resp {
	c := f.dialGitSign(req)
	out := make(chan rpc.Resp, 1)
	go func() {
		defer c.Close()
		var resp rpc.Resp
		if err := json.NewDecoder(c).Decode(&resp); err != nil {
			resp.Word = err.Error()
		}
		out <- resp
	}()
	return out
}

// waitingIDs waits until n requests each have one waiter.
func (f *fixture) waitingIDs(n int) []string {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.b.mu.Lock()
		var ids []string
		for id, w := range f.b.waiters {
			if len(w) == 1 {
				ids = append(ids, id)
			}
		}
		f.b.mu.Unlock()
		if len(ids) == n {
			return ids
		}
		time.Sleep(time.Millisecond)
	}
	f.t.Fatalf("never found %d waiting requests", n)
	return nil
}

func (f *fixture) gitSignRows() []store.Pending {
	var out []store.Pending
	for _, p := range f.b.store.Pending() {
		if strings.HasPrefix(p.Action, "git-sign ") {
			out = append(out, p)
		}
	}
	return out
}

func TestGitSignEndToEnd(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	got := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	id := f.waiting(1)
	rows := f.gitSignRows()
	if len(rows) != 1 || rows[0].ID != id || rows[0].Action != "git-sign tags" || rows[0].DenyKey != "git-sign tags" || !rows[0].Sensitive {
		t.Fatalf("pending rows %+v", rows)
	}
	// What will be signed is shown as labelled values, apart from the
	// client's claim.
	wantFacts := []store.Fact{{Label: "Tag", Value: "v1.2.3"}, {Label: "Object", Value: "commit 0123456789abcdef0123456789abcdef01234567"},
		{Label: "Tagger", Value: "Example <dev@example.com>"}, {Label: "Message", Value: "Release 1.2.3 (3 lines)"}}
	if !slices.Equal(rows[0].Facts, wantFacts) || rows[0].Reason != "https://git.example.com/example/repo.git" {
		t.Fatalf("facts %+v, reason %q", rows[0].Facts, rows[0].Reason)
	}
	// The confirmation summary names the tag too, not just the item.
	begin := f.page("/api/begin", map[string]any{"approve": []string{id}})
	if begin.Code != 200 || !strings.Contains(begin.Body.String(), `"facts":[{"label":"Tag","value":"v1.2.3"}`) ||
		!strings.Contains(begin.Body.String(), "commit 0123456789abcdef0123456789abcdef01234567") {
		t.Fatalf("begin summary: %d %s", begin.Code, begin.Body.String())
	}
	f.approve(f.key(), map[string]any{"approve": []string{id}}, nil)
	resp := <-got
	if !resp.OK {
		t.Fatalf("git-sign: %+v", resp)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sshsig.Verify(resp.Out, "git", []byte(exampleTag))
	if err != nil || string(signer.Marshal()) != string(key.Marshal()) {
		t.Fatalf("signature does not verify with the item's key: %v", err)
	}
	if keygen, err := exec.LookPath("ssh-keygen"); err == nil {
		dir := t.TempDir()
		sig, allowed := filepath.Join(dir, "tag.sig"), filepath.Join(dir, "allowed_signers")
		putFile(t, sig, string(resp.Out), 0o644)
		putFile(t, allowed, `dev@example.com namespaces="git" `+pub+"\n", 0o644)
		cmd := exec.Command(keygen, "-Y", "verify", "-f", allowed, "-I", "dev@example.com", "-n", "git", "-s", sig)
		cmd.Stdin = strings.NewReader(exampleTag)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen -Y verify: %v: %s", err, out)
		}
	}
	events := eventsOf(t, f, "git-sign")
	if len(events) != 1 || events[0].Item != "tags" || events[0].Result != "served" ||
		!strings.Contains(events[0].Detail, `tag="v1.2.3"`) || !strings.Contains(events[0].Detail, "commit=0123456789abcdef0123456789abcdef01234567") {
		t.Fatalf("audit %+v", events)
	}
	f.b.mu.Lock()
	grants := len(f.b.onceKeys)
	f.b.mu.Unlock()
	if grants != 0 || len(f.gitSignRows()) != 0 {
		t.Fatalf("approval not consumed: %d grants, rows %+v", grants, f.gitSignRows())
	}
	if resp := f.call(waitReq(0, id)); string(resp.Out) != id+" approved\n" {
		t.Fatalf("wait = %+v", resp)
	}
}

func TestGitSignDenyThenCooldown(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	got := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	id := f.waiting(1)
	if w := f.page("/api/deny", map[string]any{"ids": []string{id}}); w.Code != 200 {
		t.Fatalf("deny: %d %s", w.Code, w.Body.String())
	}
	resp := <-got
	wantWord(t, resp, "denied")
	if resp.RequestID != id || !strings.HasSuffix(resp.PageURL, "/r/"+id) {
		t.Fatalf("denial does not name the request: %+v", resp)
	}
	wantWord(t, f.call(gitSignReq("tags", pub, "git", exampleTag)), "denied")
	if e := lastGitSignRefusal(t, f); e.Item != "tags" || e.Word != "denied" || !strings.Contains(e.Detail, `tag="v1.2.3"`) {
		t.Fatalf("cooldown refusal event %+v", e)
	}
	if rows := f.gitSignRows(); len(rows) != 0 {
		t.Fatalf("a request in the cooldown was queued: %+v", rows)
	}
}

func TestGitSignRefusedBeforeQueueing(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	raw, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ssh.NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	otherLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other)))
	commit := "tree 0123456789abcdef0123456789abcdef01234567\nauthor Example <dev@example.com> 1700000000 +0000\ncommitter Example <dev@example.com> 1700000000 +0000\n\nchange\n"
	signed := exampleTag + "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
	cases := []struct {
		name string
		req  rpc.Req
		word string
	}{
		{"commit", gitSignReq("tags", pub, "git", commit), "unsupported"},
		{"not a tag", gitSignReq("tags", pub, "git", "hello\n"), "unsupported"},
		{"short object id", gitSignReq("tags", pub, "git", strings.Replace(exampleTag, "01234567\n", "\n", 1)), "unsupported"},
		{"extra header", gitSignReq("tags", pub, "git", strings.Replace(exampleTag, "\n\n", "\nencoding x\n\n", 1)), "unsupported"},
		{"already signed", gitSignReq("tags", pub, "git", signed), "unsupported"},
		{"oversized", gitSignReq("tags", pub, "git", exampleTag+strings.Repeat("x", rpc.GitSignPayloadMax)), rpc.WordBadRequest},
		{"namespace", gitSignReq("tags", pub, "file", exampleTag), "unsupported"},
		{"key mismatch", gitSignReq("tags", otherLine, "git", exampleTag), "unsupported"},
		{"not a key", gitSignReq("tags", "nonsense", "git", exampleTag), "unsupported"},
		{"unknown item", gitSignReq("ghost", pub, "git", exampleTag), "not_found"},
		{"SSH group", gitSignReq("deploy", pub, "git", exampleTag), "not_found"},
		{"no wait", func() rpc.Req { r := gitSignReq("tags", pub, "git", exampleTag); r.Wait = 0; return r }(), "unsupported"},
		{"arguments", rpc.Req{Op: "git-sign", Args: []string{"tags"}, Stdin: []byte(exampleTag), Wait: time.Minute}, "unsupported"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wantWord(t, f.call(c.req), c.word)
			if rows := f.gitSignRows(); len(rows) != 0 {
				t.Fatalf("refused request was queued: %+v", rows)
			}
			e := lastGitSignRefusal(t, f)
			if e.Word != c.word || (len(c.req.Args) == 3 && e.Item != c.req.Args[0]) {
				t.Fatalf("refusal event %+v", e)
			}
			// The tag is named once the payload parsed.
			parsed := c.name == "key mismatch" || c.name == "not a key" || c.name == "unknown item" || c.name == "SSH group" || c.name == "no wait"
			if parsed != strings.Contains(e.Detail, `tag="v1.2.3" commit=0123456789abcdef0123456789abcdef01234567`) {
				t.Fatalf("refusal detail %q", e.Detail)
			}
		})
	}
	// Refusals cost no approval, so they stay out of decisions.jsonl and serves.jsonl.
	if events := eventsOf(t, f, "git-sign"); len(events) != 0 {
		t.Fatalf("refusals reached decisions or serves: %+v", events)
	}
}

// lastGitSignRefusal is the newest refused git-sign event in the full log.
func lastGitSignRefusal(t *testing.T, f *fixture) audit.Event {
	t.Helper()
	events, err := f.b.audit.Tail(200)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(events) - 1; i >= 0; i-- {
		if e := events[i]; e.Type == "git-sign" && e.Result == "refused" {
			return e
		}
	}
	t.Fatal("no refused git-sign event")
	return audit.Event{}
}

// A client that goes away while waiting gets nothing. Its row goes too,
// since nobody can receive that signature, and opgate wait reports expired.
func TestGitSignDisconnectExpiresRow(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	c := f.dialGitSign(gitSignReq("tags", pub, "git", exampleTag))
	id := f.waiting(1)
	c.Close()
	f.noGitSignRows()
	if resp := f.call(waitReq(0, id)); string(resp.Out) != id+" expired\n" {
		t.Fatalf("wait = %+v", resp)
	}
	if events := eventsOf(t, f, "git-sign"); len(events) != 0 {
		t.Fatalf("signed for a closed connection: %+v", events)
	}
}

// noGitSignRows waits until no git-sign row is pending.
func (f *fixture) noGitSignRows() {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(f.gitSignRows()) != 0 {
		if time.Now().After(deadline) {
			f.t.Fatalf("rows left: %+v", f.gitSignRows())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Requests whose callers went away leave no rows, so they cannot fill the
// queue that per-use SSH signatures share.
func TestGitSignAbandonedRequestsDoNotFillQueue(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	for i := range 25 {
		tag := strings.Replace(exampleTag, "tag v1.2.3", fmt.Sprintf("tag v1.2.%d", i+10), 1)
		c := f.dialGitSign(gitSignReq("tags", pub, "git", tag))
		f.waiting(1)
		c.Close()
		f.noGitSignRows()
	}
	got := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	id := f.waiting(1)
	f.approve(f.key(), map[string]any{"approve": []string{id}}, nil)
	if r := <-got; !r.OK {
		t.Fatalf("request after 25 abandoned ones: %+v", r)
	}
}

// A restart drops persisted signature rows: no waiting connection survives it.
func TestSignatureRowsDroppedAtStartup(t *testing.T) {
	f := newFixture(t)
	for _, action := range []string{"git-sign tags", "ssh-sign deploy"} {
		if _, err := f.b.store.AddPending(store.Pending{Kind: store.KindAction, Action: action, Digest: action, Waiting: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.b.store.AddPending(store.Pending{Kind: store.KindUnlock, Action: "unlock arm"}); err != nil {
		t.Fatal(err)
	}
	f.stop()
	f.start()
	rows := f.b.store.Pending()
	if len(rows) != 1 || rows[0].Action != "unlock arm" {
		t.Fatalf("rows after restart: %+v", rows)
	}
}

// Denying one tag denies the item's other pending tags too, answering their
// waiters, so none can be approved during the cooldown.
func TestGitSignDenyTakesSiblings(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	other := strings.Replace(exampleTag, "tag v1.2.3", "tag v2.0.0", 1)
	a := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	first := f.waiting(1)
	b := f.gitSignAsync(gitSignReq("tags", pub, "git", other))
	f.waitingIDs(2)
	if w := f.page("/api/deny", map[string]any{"ids": []string{first}}); w.Code != 200 {
		t.Fatalf("deny: %d %s", w.Code, w.Body.String())
	}
	wantWord(t, <-a, "denied")
	rb := <-b
	wantWord(t, rb, "denied")
	if len(f.gitSignRows()) != 0 {
		t.Fatalf("sibling left pending: %+v", f.gitSignRows())
	}
	if resp := f.call(waitReq(0, rb.RequestID)); string(resp.Out) != rb.RequestID+" denied\n" {
		t.Fatalf("wait = %+v", resp)
	}
}

// Removing the item on reload answers its waiting request, and the page then
// refuses to approve the leftover row.
func TestGitSignItemRemovedOnReload(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	got := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	id := f.waiting(1)
	putFile(t, f.items, "", 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	resp := <-got
	wantWord(t, resp, "locked")
	// The answered row has no waiter left, so it is gone and reads as
	// expired; nothing is left to approve.
	f.noGitSignRows()
	if resp := f.call(waitReq(0, id)); string(resp.Out) != id+" expired\n" {
		t.Fatalf("wait = %+v", resp)
	}
	if events := eventsOf(t, f, "git-sign"); len(events) != 0 {
		t.Fatalf("signed after removal: %+v", events)
	}
}

// A new key for the item answers a waiting request: it asked for the old key.
func TestGitSignKeyChangeAnswersRequest(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	got := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	f.waiting(1)
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	r := f.b.enroll(AdminRequest{Op: "ssh-new", Args: []string{"tags"}}, func() AdminResponse { return AdminResponse{} })
	f.b.mu.Unlock()
	if r.Code != 0 {
		t.Fatalf("ssh-new: %+v", r)
	}
	wantWord(t, <-got, "locked")
}

func tagWith(name, tagger, body string) string {
	return "object 0123456789abcdef0123456789abcdef01234567\ntype commit\ntag " + name + "\ntagger " + tagger + "\n\n" + body
}

const okTagger = "X <x@example.com> 1700000000 +0000"

// A tag name or tagger that could pose as page text is refused: only what
// git itself produces is shown.
func TestGitTagParserRefusesForgery(t *testing.T) {
	forged := "v1.0 · commit 0123456789ab · tagger A <a@b> · message \"x\""
	for name, payload := range map[string]string{
		"forged name":      tagWith(forged, okTagger, "x\n"),
		"space":            tagWith("v1 0", okTagger, "x\n"),
		"tilde":            tagWith("v1~1", okTagger, "x\n"),
		"caret":            tagWith("v1^", okTagger, "x\n"),
		"colon":            tagWith("v1:x", okTagger, "x\n"),
		"question":         tagWith("v1?", okTagger, "x\n"),
		"star":             tagWith("v1*", okTagger, "x\n"),
		"bracket":          tagWith("v1[", okTagger, "x\n"),
		"backslash":        tagWith("v1\\x", okTagger, "x\n"),
		"dot dot":          tagWith("v1..2", okTagger, "x\n"),
		"at brace":         tagWith("v1@{1}", okTagger, "x\n"),
		"leading dash":     tagWith("-v1", okTagger, "x\n"),
		"lock":             tagWith("v1.lock", okTagger, "x\n"),
		"trailing slash":   tagWith("v1/", okTagger, "x\n"),
		"dot component":    tagWith("rel/.v1", okTagger, "x\n"),
		"control":          tagWith("v1\x1b", okTagger, "x\n"),
		"tagger no email":  tagWith("v1", "X 1700000000 +0000", "x\n"),
		"tagger brackets":  tagWith("v1", "A <a@b> · message <x@y> 1700000000 +0000", "x\n"),
		"tagger no time":   tagWith("v1", "X <x@example.com>", "x\n"),
		"tagger bad zone":  tagWith("v1", "X <x@example.com> 1700000000 0000", "x\n"),
		"invalid UTF-8":    tagWith("v1", okTagger, "caf\xe9\n"),
		"invalid UTF-8 hd": tagWith("v1", "X\xff <x@example.com> 1700000000 +0000", "x\n"),
	} {
		if _, err := parseGitTag([]byte(payload)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, good := range []string{"v1.2.3", "release/2026-12", "v1.0-rc.1"} {
		if _, err := parseGitTag([]byte(tagWith(good, okTagger, "x\n"))); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

func TestGitTagFacts(t *testing.T) {
	tag, err := parseGitTag([]byte(tagWith("v1", okTagger, "\n  \nFirst real line\nmore\n")))
	if err != nil {
		t.Fatal(err)
	}
	if got := tag.facts()[3]; got.Value != "First real line (4 lines)" {
		t.Fatalf("message fact %q", got.Value)
	}
	tag, err = parseGitTag([]byte(tagWith("v1", okTagger, "one line\n")))
	if err != nil {
		t.Fatal(err)
	}
	if got := tag.facts()[3]; got.Value != "one line" {
		t.Fatalf("message fact %q", got.Value)
	}
	tag, err = parseGitTag([]byte(tagWith("v1", okTagger, "")))
	if err != nil {
		t.Fatal(err)
	}
	if got := tag.facts()[3]; got.Value != "(empty)" {
		t.Fatalf("empty message fact %q", got.Value)
	}
	long := strings.Replace(tagWith("v1", okTagger, "x\n"), "0123456789abcdef0123456789abcdef01234567", strings.Repeat("ab", 32), 1)
	tag, err = parseGitTag([]byte(long))
	if err != nil || tag.facts()[1].Value != "commit "+strings.Repeat("ab", 32) {
		t.Fatalf("SHA-256 object: %v %+v", err, tag.facts())
	}
}

// Two different tags for one item queue two rows, and each approval reaches
// only the connection that asked for that tag.
func TestGitSignDistinctTagsGetOwnRows(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	other := strings.Replace(exampleTag, "tag v1.2.3", "tag v2.0.0", 1)
	a := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	f.waiting(1)
	b := f.gitSignAsync(gitSignReq("tags", pub, "git", other))
	ids := f.waitingIDs(2)
	rows := f.gitSignRows()
	if len(rows) != 2 || rows[0].Digest == rows[1].Digest {
		t.Fatalf("rows %+v", rows)
	}
	idFor := map[string]string{}
	for _, r := range rows {
		idFor[r.Facts[0].Value] = r.ID
	}
	if len(ids) != 2 || idFor["v1.2.3"] == "" || idFor["v2.0.0"] == "" {
		t.Fatalf("rows %+v", rows)
	}
	f.approve(f.key(), map[string]any{"approve": []string{idFor["v2.0.0"]}}, nil)
	rb := <-b
	if !rb.OK {
		t.Fatalf("second tag: %+v", rb)
	}
	if _, err := sshsig.Verify(rb.Out, "git", []byte(other)); err != nil {
		t.Fatalf("second signature is not over the second tag: %v", err)
	}
	select {
	case r := <-a:
		t.Fatalf("first request answered by the second approval: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}
	f.approve(f.key(), map[string]any{"approve": []string{idFor["v1.2.3"]}}, nil)
	ra := <-a
	if !ra.OK {
		t.Fatalf("first tag: %+v", ra)
	}
	if _, err := sshsig.Verify(ra.Out, "git", []byte(exampleTag)); err != nil {
		t.Fatalf("first signature: %v", err)
	}
}

// The first waiter leaving does not disturb a second tag's request.
func TestGitSignFirstWaiterLeaves(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	other := strings.Replace(exampleTag, "tag v1.2.3", "tag v2.0.0", 1)
	c := f.dialGitSign(gitSignReq("tags", pub, "git", exampleTag))
	first := f.waiting(1)
	b := f.gitSignAsync(gitSignReq("tags", pub, "git", other))
	f.waitingIDs(2)
	c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		f.b.mu.Lock()
		gone := f.b.waitOwners[first] == nil
		f.b.mu.Unlock()
		if gone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first waiter not released")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var second string
	for _, r := range f.gitSignRows() {
		if r.ID != first {
			second = r.ID
		}
	}
	f.approve(f.key(), map[string]any{"approve": []string{second}}, nil)
	if r := <-b; !r.OK {
		t.Fatalf("second tag after the first left: %+v", r)
	}
	if resp := f.call(waitReq(0, first)); string(resp.Out) != first+" expired\n" {
		t.Fatalf("first row: %+v", resp)
	}
}

// The same tag asked for again while the first request waits joins its row,
// and cannot replace the reason or facts the owner is reading.
func TestGitSignReasonFixedWhileWaiting(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	a := f.gitSignAsync(gitSignReq("tags", pub, "git", exampleTag))
	id := f.waiting(1)
	req := gitSignReq("tags", pub, "git", exampleTag)
	req.Reason = "a different claim"
	b := f.gitSignAsync(req)
	f.waiting(2)
	rows := f.gitSignRows()
	if len(rows) != 1 || rows[0].ID != id || rows[0].Reason != "https://git.example.com/example/repo.git" || rows[0].Facts[0].Value != "v1.2.3" {
		t.Fatalf("rows %+v", rows)
	}
	f.approve(f.key(), map[string]any{"approve": []string{id}}, nil)
	if r := <-a; !r.OK {
		t.Fatalf("owner: %+v", r)
	}
	wantWord(t, <-b, "not_approved")
}

// A key enrolled for one kind is not found after the item changes kind.
func TestGitSignKeyNotReusedAcrossKinds(t *testing.T) {
	f := newFixture(t)
	pub := f.addGitSign()
	putFile(t, f.items, "[item.tags]\nkind = \"ssh-group\"\nmode = \"per-use\"\nstorage = \"sealed\"\ndefault = \"1h\"\nmax = \"1h\"\n", 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Lock()
	item := f.b.items.Items["tags"]
	sshKey, sealed := f.b.publicKey("tags"), f.b.seal.Has(sealedKeyName(item))
	f.b.mu.Unlock()
	if sshKey != nil || sealed {
		t.Fatal("the git-sign key became the SSH group's key")
	}
	putFile(t, f.items, "[item.tags]\nkind = \"git-sign\"\nstorage = \"sealed\"\n", 0600)
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	f.b.mu.Lock()
	back := f.b.publicKey("tags")
	f.b.mu.Unlock()
	if back == nil || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(back))) != pub {
		t.Fatal("git-sign key lost after the kind came back")
	}
	// And the reverse: an SSH group's key never signs tags.
	g := newFixture(t)
	putFile(t, g.items, "[item.tags]\nkind = \"ssh-group\"\nmode = \"per-use\"\nstorage = \"sealed\"\ndefault = \"1h\"\nmax = \"1h\"\n", 0600)
	if err := g.b.reloadChecked(g.cfg, g.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	g.b.mu.Lock()
	if err := g.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	r := g.b.enroll(AdminRequest{Op: "ssh-new", Args: []string{"tags"}}, func() AdminResponse { return AdminResponse{} })
	g.b.mu.Unlock()
	if r.Code != 0 {
		t.Fatalf("ssh-new: %+v", r)
	}
	putFile(t, g.items, "[item.tags]\nkind = \"git-sign\"\nstorage = \"sealed\"\n", 0600)
	if err := g.b.reloadChecked(g.cfg, g.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	wantWord(t, g.call(gitSignReq("tags", strings.TrimSpace(r.Out), "git", exampleTag)), "not_found")
}

// A per-use SSH signature row also goes once its last waiter leaves; a
// non-signature action row stays.
func TestUnheldSSHSignRowDropped(t *testing.T) {
	f := newFixture(t)
	f.b.mu.Lock()
	ssh, err := f.b.store.AddPending(store.Pending{Kind: store.KindAction, Action: "ssh-sign deploy", DenyKey: "ssh-sign deploy", Waiting: 2})
	if err != nil {
		t.Fatal(err)
	}
	read, err := f.b.store.AddPending(store.Pending{Kind: store.KindAction, Action: "read " + onceRef, Ref: onceRef, Waiting: 1})
	if err != nil {
		t.Fatal(err)
	}
	owner, other := f.b.addWaiter(ssh), f.b.addWaiter(ssh)
	w := f.b.addWaiter(read)
	f.b.mu.Unlock()
	f.b.releaseWaiter(ssh.ID, other)
	if !slices.ContainsFunc(f.b.store.Pending(), func(p store.Pending) bool { return p.ID == ssh.ID }) {
		t.Fatal("row dropped while its owner still waits")
	}
	f.b.releaseWaiter(ssh.ID, owner)
	f.b.releaseWaiter(read.ID, w)
	rows := f.b.store.Pending()
	if len(rows) != 1 || rows[0].ID != read.ID {
		t.Fatalf("rows %+v", rows)
	}
	if resp := f.call(waitReq(0, ssh.ID)); string(resp.Out) != ssh.ID+" expired\n" {
		t.Fatalf("wait = %+v", resp)
	}
}
