package ghmint_test

import (
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghmint"
)

// A verification is bound to the installation it checked. Re-pointed to
// another installation of the same account and approved again, the minter
// mints nothing, daily or per change, until it is verified again.
func TestRepointedMinterNeedsFreshVerification(t *testing.T) {
	r := newRig(t)
	key, _ := testKey(t)
	moved := installation(false)
	moved.ID = instID + 1
	r.fake.AddApp(clientID, &key.PublicKey, moved, repo, "other-repo")
	r.mu.Lock()
	mc := r.cfg.Minters["main"]
	mc.InstallationID = moved.ID
	r.cfg.Minters["main"] = mc
	r.mu.Unlock()
	a := r.approve(projectScope)
	c := r.addChange("c1", time.Hour)
	_, err := r.m.Daily(t.Context(), a)
	wantWord(t, err, "mint_failed")
	_, err = r.m.Change(t.Context(), c.ID, project)
	wantWord(t, err, "mint_failed")
	if n := r.calls("POST"); n != 0 {
		t.Fatalf("%d creates on a verification of another installation", n)
	}
	if ghmint.VerifiedAs(r.st.GH().Minters["main"], mc) {
		t.Fatal("the old verification counts for the re-pointed minter")
	}
	if _, err := r.m.Verify(t.Context(), "main"); err != nil {
		t.Fatal(err)
	}
	must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
}

// Locking a daily token also revokes the one it replaced, still in its
// replace grace.
func TestLockRevokesPredecessorInGrace(t *testing.T) {
	r := newRig(t)
	a := r.approve(projectScope)
	old := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	r.advance(51 * time.Minute)
	cur := must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
	if cur.RecordID == old.RecordID || !r.isLive(old.Token) {
		t.Fatal("no replacement with the old token in grace")
	}
	if err := r.m.Lock(t.Context(), cur.RecordID); err != nil {
		t.Fatal(err)
	}
	if r.isLive(cur.Token) || r.isLive(old.Token) {
		t.Fatalf("live after the lock: new %v, old %v", r.isLive(cur.Token), r.isLive(old.Token))
	}
}

// Locking a change token also revokes the change's predecessor in grace.
func TestLockChangeTokenRevokesPredecessor(t *testing.T) {
	r := newRig(t)
	c := r.addChange("c1", 4*time.Hour)
	old := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	r.advance(51 * time.Minute)
	cur := must[ghmint.Served](t)(r.m.Change(t.Context(), c.ID, project))
	if cur.RecordID == old.RecordID || !r.isLive(old.Token) {
		t.Fatal("no replacement with the old token in grace")
	}
	if err := r.m.Lock(t.Context(), cur.RecordID); err != nil {
		t.Fatal(err)
	}
	if r.isLive(cur.Token) || r.isLive(old.Token) {
		t.Fatalf("live after the lock: new %v, old %v", r.isLive(cur.Token), r.isLive(old.Token))
	}
}

// A token GitHub describes as reaching beyond the request (another
// repository, a permission not asked for, or a higher level) is revoked
// and refused with mint_failed; nothing is served or recorded.
func TestMintRefusesWiderToken(t *testing.T) {
	for name, widen := range map[string]struct {
		repos []string
		perms map[string]string
	}{
		"repository":       {repos: []string{"other-repo"}},
		"permission":       {perms: map[string]string{"issues": "read"}},
		"permission level": {perms: map[string]string{"contents": "admin"}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			a := r.approve(projectScope)
			r.fake.WidenNext(widen.repos, widen.perms)
			_, err := r.m.Daily(t.Context(), a)
			wantWord(t, err, "mint_failed")
			if live := r.fake.Live(); len(live) != 0 {
				t.Fatalf("the wider token is live: %d", len(live))
			}
			if len(r.tokens()) != 0 || ghmint.ValueCount(r.m) != 0 {
				t.Fatal("the wider token was kept")
			}
			// The next, well-behaved mint serves.
			must[ghmint.Served](t)(r.m.Daily(t.Context(), a))
		})
	}
}
