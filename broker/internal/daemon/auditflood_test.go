package daemon

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// While a window-mode SSH group is unlocked, a caller on its socket can sign
// as fast as it likes. Each signature is recorded, in serves.jsonl, and none
// reaches decisions.jsonl, so the signatures cannot rotate the owner's
// decisions off disk.
func TestSSHSignFloodLeavesDecisionsAlone(t *testing.T) {
	f := newFixture(t)
	putFile(t, f.items, `[item.example]
kind = "ssh-group"
mode = "window"
default = "1h"
max = "1h"
storage = "sealed"
`, 0600)
	f.b.runDir = f.dir
	if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	defer f.b.closeSSH()
	f.b.mu.Lock()
	if err := f.b.seal.Unlock(nil, ""); err != nil {
		t.Fatal(err)
	}
	enrolled := f.b.enroll(AdminRequest{Op: "ssh-new", Args: []string{"example"}}, func() AdminResponse { return AdminResponse{} })
	f.b.mu.Unlock()
	if enrolled.Code != 0 {
		t.Fatalf("enrolment %#v", enrolled)
	}
	f.approve(f.key(), map[string]any{"items": map[string]string{"example": "1h"}}, nil)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(enrolled.Out))
	if err != nil {
		t.Fatal(err)
	}
	data := ssh.Marshal(struct {
		Session               string
		Msg                   byte
		User, Service, Method string
		HasSig                bool
		Algorithm             string
		Key                   []byte
	}{"example-session", 50, "example", "ssh-connection", "publickey", true, pub.Type(), pub.Marshal()})
	size := func(name string) int64 {
		fi, err := os.Stat(filepath.Join(f.dir, "audit", name))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	c, err := net.Dial("unix", filepath.Join(f.dir, "ssh-example.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ac := agent.NewClient(c)
	const n = 200
	before := size("decisions.jsonl")
	served, err := f.b.audit.TailServes(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := ac.Sign(pub, data); err != nil {
			t.Fatalf("sign %d: %v", i, err)
		}
	}
	if grew := size("decisions.jsonl") - before; grew != 0 {
		t.Fatalf("%d signatures wrote %d bytes to decisions.jsonl", n, grew)
	}
	after, err := f.b.audit.TailServes(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	var signs, uses int
	for _, e := range after[len(served):] {
		switch e.Type {
		case "ssh-sign":
			signs++
		case "grant-use":
			uses++
		}
	}
	if signs != n || uses != n {
		t.Fatalf("serves.jsonl gained %d ssh-sign and %d grant-use records for %d signatures", signs, uses, n)
	}
}

// A daily mint that Cloudflare refuses can be retried by any cf run. Each
// attempt is recorded in serves.jsonl, and none reaches decisions.jsonl.
func TestFailedDailyMintsLeaveDecisionsAlone(t *testing.T) {
	f, fake := cfApprovedFixture(t)
	f.arm()
	fake.FailNextMethod("POST", 1000, 500)
	mints := func() int {
		evs, err := f.b.audit.TailDecisions(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range evs {
			if e.Type == "cf-mint" {
				n++
			}
		}
		return n
	}
	before := mints()
	const n = 20
	for range n {
		if r := cfToken(f); r.OK {
			t.Fatal("a refused mint served a token")
		}
	}
	if got := mints() - before; got != 0 {
		t.Fatalf("%d failed mints added %d cf-mint decisions", n, got)
	}
	failed := 0
	served, _ := f.b.audit.TailServes(1 << 20)
	for _, e := range served {
		if e.Type == "cf-mint" && e.Result == "failed" {
			failed++
		}
	}
	if failed != n {
		t.Fatalf("serves.jsonl holds %d failed mints, want %d", failed, n)
	}
}
