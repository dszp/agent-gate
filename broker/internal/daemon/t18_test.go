package daemon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/opcli"
)

// prfOnly switches the fixture to PRF-only mode with key's wrap proven on
// both platforms, then closes the seal.
func prfOnly(t *testing.T, f *fixture, key softwareKey, prf []byte) {
	t.Helper()
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	for _, platform := range []string{"ios", "macos"} {
		if err := f.b.unlockNow(key.pk, prf, platform); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.b.seal.RequirePRF(f.b.store.PRFEvidence()); err != nil {
		t.Fatal(err)
	}
	f.b.seal.Lock()
}

func sealedValue(t *testing.T, f *fixture, set string) []byte {
	t.Helper()
	name := tokenName(f.b.cfg, opcli.TokenKey{Account: "example", Set: set})
	data, err := os.ReadFile(filepath.Join(f.b.stateDir, "sealed", "values", name+".bin"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return data
}

func requestEnrollToken(t *testing.T, f *fixture) []string {
	t.Helper()
	r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-token example project"}})
	parts := strings.Fields(r.Out)
	if r.Code != 0 || len(parts) != 2 {
		t.Fatalf("request: %+v", r)
	}
	return parts
}

// T18 item 1: in PRF-only mode with the seal closed, the enrolment's own
// approval opens the seal for that operation alone and it closes again.
func TestEnrollmentOpensSealWithApprovalPRF(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x33}, 32)
	prfOnly(t, f, key, prf)
	before := sealedValue(t, f, "project")
	parts := requestEnrollToken(t, f)

	begin := f.page("/api/begin", map[string]any{"approve": []string{parts[0]}})
	var b struct{ PRFSalt string }
	if begin.Code != 200 || json.Unmarshal(begin.Body.Bytes(), &b) != nil || b.PRFSalt == "" {
		t.Fatalf("begin for a sealed enrolment must request PRF: %d %s", begin.Code, begin.Body.String())
	}
	if w := f.finish(key, begin, prf); w.Code != 200 {
		t.Fatalf("finish: %d %s", w.Code, w.Body.String())
	}
	r := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: parts[0], Token: parts[1], Input: []byte("new-project-token")})
	if r.Code != 0 {
		t.Fatalf("enroll: %+v", r)
	}
	if f.b.seal.Unlocked() {
		t.Fatal("seal stayed open after the enrolment")
	}
	st := f.b.grants.Snapshot()
	if !st.Arm.IsZero() || !st.Open.IsZero() || len(st.Items) != 0 {
		t.Fatalf("enrolment created a grant: %+v", st)
	}
	if bytes.Equal(before, sealedValue(t, f, "project")) {
		t.Fatal("token was not written")
	}
	events := eventsOf(t, f, "seal")
	if len(events) != 1 || events[0].Detail != "open-for enroll-token example project" || events[0].Passkey != key.pk.ID {
		t.Fatalf("seal audit: %+v", events)
	}
}

// In PRF-only mode with the seal closed, an approval whose PRF output is
// missing or does not open a wrap is refused on the page with the cause; the
// request stays pending and nothing is written.
func TestSealedEnrollmentApprovalWithoutUsablePRFIsRefused(t *testing.T) {
	for name, approvalPRF := range map[string][]byte{
		"carried no PRF output":     nil,
		"does not open a seal wrap": bytes.Repeat([]byte{0x44}, 32),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			key := f.key()
			prf := bytes.Repeat([]byte{0x33}, 32)
			prfOnly(t, f, key, prf)
			before := sealedValue(t, f, "project")
			parts := requestEnrollToken(t, f)
			begin := f.page("/api/begin", map[string]any{"approve": []string{parts[0]}})
			w := f.finish(key, begin, approvalPRF)
			if w.Code != 409 || !strings.Contains(w.Body.String(), name) {
				t.Fatalf("finish: %d %s", w.Code, w.Body.String())
			}
			if r := f.adminRPC(0, AdminRequest{Op: "approval-status", Args: parts}); r.Code != 77 {
				t.Fatalf("request no longer pending: %+v", r)
			}
			if f.b.seal.Unlocked() || !bytes.Equal(before, sealedValue(t, f, "project")) || len(eventsOf(t, f, "seal")) != 0 {
				t.Fatal("a refused approval changed state")
			}
		})
	}
}

// Approved while something held the seal open, without usable PRF output:
// the enrolment after the seal closed fails with the cause, writes nothing.
func TestEnrollmentWithoutUsablePRFWritesNothing(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x33}, 32)
	prfOnly(t, f, key, prf)
	before := sealedValue(t, f, "project")
	parts := requestEnrollToken(t, f)
	if err := f.b.seal.Unlock(prf, key.pk.ID); err != nil {
		t.Fatal(err)
	}
	f.approve(key, map[string]any{"approve": []string{parts[0]}}, nil)
	f.b.seal.Lock()
	r := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: parts[0], Token: parts[1], Input: []byte("new-project-token")})
	if r.Code != 70 || !strings.Contains(r.Detail, "carried no PRF output") || !strings.Contains(r.Detail, "nothing was written") {
		t.Fatalf("enroll: %+v", r)
	}
	if f.b.seal.Unlocked() || !bytes.Equal(before, sealedValue(t, f, "project")) || len(eventsOf(t, f, "seal")) != 0 {
		t.Fatal("a failed enrolment changed state")
	}
}

// With no passkey able to open the seal, the request is refused before it
// is queued.
func TestSealedEnrollmentRefusedEarlyWithoutPRFWrap(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x33}, 32)
	prfOnly(t, f, key, prf)
	if err := f.b.seal.RemovePRFWrap(key.pk.ID); err != nil {
		t.Fatal(err)
	}
	r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-token example project"}})
	if r.Code != 78 || !strings.Contains(r.Detail, "no registered passkey has a PRF wrap") {
		t.Fatalf("request: %+v", r)
	}
	if len(f.b.store.AdminRequests()) != 0 {
		t.Fatal("refused request was queued")
	}
	// An operation that does not touch the seal is still queued.
	if r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "enroll-pushover"}}); r.Code != 0 {
		t.Fatalf("pushover request: %+v", r)
	}
}

// approvedEnrollToken queues and approves enroll-token with prf in
// PRF-only mode and returns the request ID and token.
func approvedEnrollToken(t *testing.T, f *fixture, key softwareKey, prf []byte) []string {
	t.Helper()
	parts := requestEnrollToken(t, f)
	f.approve(key, map[string]any{"approve": []string{parts[0]}}, prf)
	return parts
}

func allZero(b []byte) bool { return !slices.ContainsFunc(b, func(c byte) bool { return c != 0 }) }

// The kept PRF output is zeroed whenever the approval ends: consumed,
// cancelled or expired.
func TestEnrollmentPRFOutputZeroedWhenApprovalEnds(t *testing.T) {
	prf := bytes.Repeat([]byte{0x33}, 32)
	for _, end := range []string{"consume", "cancel", "expire"} {
		t.Run(end, func(t *testing.T) {
			f := newFixture(t)
			key := f.key()
			prfOnly(t, f, key, prf)
			parts := approvedEnrollToken(t, f, key, prf)
			f.b.mu.Lock()
			kept := f.b.admin[parts[0]].prf
			f.b.mu.Unlock()
			if len(kept) != 32 || allZero(kept) {
				t.Fatalf("PRF output not kept: %x", kept)
			}
			switch end {
			case "consume":
				r := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: parts[0], Token: parts[1], Input: []byte("t")})
				if r.Code != 0 {
					t.Fatalf("enroll: %+v", r)
				}
			case "cancel":
				if r := f.adminRPC(0, AdminRequest{Op: "cancel", Args: parts[:1]}); r.Code != 0 {
					t.Fatalf("cancel: %+v", r)
				}
			case "expire":
				f.b.mu.Lock()
				f.b.admin[parts[0]].expires = time.Now().Add(-time.Second)
				f.b.expireAdmin()
				f.b.mu.Unlock()
			}
			f.b.mu.Lock()
			_, still := f.b.admin[parts[0]]
			f.b.mu.Unlock()
			if still || !allZero(kept) {
				t.Fatalf("after %s: still held %v, output %x", end, still, kept)
			}
		})
	}
}

// Another request's token cannot use this request's PRF output, and a
// refused credential neither opens the seal nor audits an opening.
func TestEnrollmentPRFOutputBoundToItsRequest(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x33}, 32)
	prfOnly(t, f, key, prf)
	a := approvedEnrollToken(t, f, key, prf)
	b := approvedEnrollToken(t, f, key, prf)
	for _, mixed := range [][]string{{a[0], b[1]}, {b[0], a[1]}, {a[0], "wrong"}} {
		r := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: mixed[0], Token: mixed[1], Input: []byte("t")})
		if r.Code != 75 {
			t.Fatalf("mixed credential %v: %+v", mixed, r)
		}
	}
	// A matching credential for a different target is refused too.
	other := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "sensitive"}, RequestID: a[0], Token: a[1], Input: []byte("t")})
	if other.Code != 78 {
		t.Fatalf("other target: %+v", other)
	}
	if f.b.seal.Unlocked() || len(eventsOf(t, f, "seal")) != 0 {
		t.Fatal("a refused credential opened the seal or audited an opening")
	}
	for _, p := range [][]string{a, b} {
		if r := f.adminRPC(0, AdminRequest{Op: "approval-status", Args: p}); r.Code != 0 {
			t.Fatalf("refusals spent approval %s: %+v", p[0], r)
		}
	}
}

// Machine-wrap mode keeps no PRF output; a wrong credential there does not
// open the seal or audit an opening either.
func TestMachineModeEnrollmentKeepsNoPRF(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	parts := requestEnrollToken(t, f)
	f.approve(key, map[string]any{"approve": []string{parts[0]}}, bytes.Repeat([]byte{0x33}, 32))
	f.b.mu.Lock()
	kept := f.b.admin[parts[0]].prf
	f.b.mu.Unlock()
	if kept != nil {
		t.Fatal("machine mode kept PRF output")
	}
	f.b.seal.Lock()
	if r := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: parts[0], Token: "wrong", Input: []byte("t")}); r.Code != 75 {
		t.Fatalf("wrong token: %+v", r)
	}
	if f.b.seal.Unlocked() || len(eventsOf(t, f, "seal")) != 0 {
		t.Fatal("wrong token opened the seal or audited it")
	}
	if r := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: parts[0], Token: parts[1], Input: []byte("t")}); r.Code != 0 {
		t.Fatalf("enroll: %+v", r)
	}
	if f.b.seal.Unlocked() || len(eventsOf(t, f, "seal")) != 1 {
		t.Fatal("machine-mode enrolment did not open and close the seal once")
	}
}

// A passkey removed after approving no longer opens the seal for it.
func TestEnrollmentPRFOutputDroppedWithItsPasskey(t *testing.T) {
	f := newFixture(t)
	key := f.key()
	prf := bytes.Repeat([]byte{0x33}, 32)
	prfOnly(t, f, key, prf)
	parts := approvedEnrollToken(t, f, key, prf)
	if err := f.b.store.RemovePasskey(key.pk.ID); err != nil {
		t.Fatal(err)
	}
	r := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: parts[0], Token: parts[1], Input: []byte("t")})
	if r.Code != 70 || !strings.Contains(r.Detail, "passkey was removed") {
		t.Fatalf("enroll: %+v", r)
	}
	if f.b.seal.Unlocked() || len(eventsOf(t, f, "seal")) != 0 {
		t.Fatal("removed passkey's output opened the seal")
	}
}

// ssh-new and ssh-import open the seal with their approval in PRF-only mode
// and close it again.
func TestSSHEnrollmentOpensSealWithApprovalPRF(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	importInput := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), '\n')
	for _, op := range []string{"ssh-new", "ssh-import"} {
		t.Run(op, func(t *testing.T) {
			f := newFixture(t)
			putFile(t, f.items, "[item.example]\nkind = \"ssh-group\"\nmode = \"window\"\ndefault = \"1h\"\nmax = \"1h\"\nstorage = \"sealed\"\n", 0600)
			f.b.runDir = f.dir
			if err := f.b.reloadChecked(f.cfg, f.items, func(string) error { return nil }); err != nil {
				t.Fatal(err)
			}
			defer f.b.closeSSH()
			key := f.key()
			prf := bytes.Repeat([]byte{0x33}, 32)
			prfOnly(t, f, key, prf)
			r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: op + " example"}})
			parts := strings.Fields(r.Out)
			if r.Code != 0 || len(parts) != 2 {
				t.Fatalf("request: %+v", r)
			}
			f.approve(key, map[string]any{"approve": []string{parts[0]}}, prf)
			req := AdminRequest{Op: op, Args: []string{"example"}, RequestID: parts[0], Token: parts[1]}
			if op == "ssh-import" {
				req.Input = importInput
			}
			if r := f.adminRPC(0, req); r.Code != 0 {
				t.Fatalf("%s: %+v", op, r)
			}
			if f.b.seal.Unlocked() {
				t.Fatal("seal stayed open")
			}
			if !f.b.seal.Has(sealedSSHName("example")) {
				t.Fatal("key not sealed")
			}
			events := eventsOf(t, f, "seal")
			if len(events) != 1 || events[0].Detail != "open-for "+op+" example" {
				t.Fatalf("seal audit: %+v", events)
			}
		})
	}
}

// Only the deploy SSH label is accepted on an admin request.
func TestAdminRequestViaLabel(t *testing.T) {
	f := newFixture(t)
	if r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "restart", Via: approve.ViaDeploySSH}}); r.Code != 0 {
		t.Fatalf("deploy-ssh: %+v", r)
	}
	if r := f.adminRPC(0, AdminRequest{Op: "request", Payload: approve.Payload{Action: "admin", Admin: "restart", Via: "elsewhere"}}); r.Code != 64 {
		t.Fatalf("unknown via: %+v", r)
	}
}
