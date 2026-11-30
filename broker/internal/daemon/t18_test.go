package daemon

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

// An approval whose PRF output is missing or does not open a wrap fails the
// enrolment with the cause and writes nothing.
func TestEnrollmentWithoutUsablePRFWritesNothing(t *testing.T) {
	for name, approvalPRF := range map[string][]byte{
		"no PRF output":             nil,
		"does not open a seal wrap": bytes.Repeat([]byte{0x44}, 32),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			key := f.key()
			prf := bytes.Repeat([]byte{0x33}, 32)
			prfOnly(t, f, key, prf)
			before := sealedValue(t, f, "project")
			parts := requestEnrollToken(t, f)
			f.approve(key, map[string]any{"approve": []string{parts[0]}}, approvalPRF)
			r := f.adminRPC(0, AdminRequest{Op: "enroll-token", Args: []string{"example", "project"}, RequestID: parts[0], Token: parts[1], Input: []byte("new-project-token")})
			if r.Code != 70 || !strings.Contains(r.Detail, name) || !strings.Contains(r.Detail, "nothing was written") {
				t.Fatalf("enroll: %+v", r)
			}
			if f.b.seal.Unlocked() || !bytes.Equal(before, sealedValue(t, f, "project")) {
				t.Fatal("a failed enrolment changed state")
			}
			if len(eventsOf(t, f, "seal")) != 0 {
				t.Fatal("seal audited as opened")
			}
		})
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
