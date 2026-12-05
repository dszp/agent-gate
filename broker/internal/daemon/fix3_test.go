package daemon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestUnverifiedRefBatchReportsAllFailuresAndKeepsSelectedUnlock(t *testing.T) {
	f := newFixture(t)
	missingItems := []string{strings.Repeat("m", 26), strings.Repeat("n", 26)}
	missingRefs := []string{"op://" + testVault + "/" + missingItems[0] + "/password", "op://" + testVault + "/" + missingItems[1] + "/password"}
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q,%q]}`, testRef, missingRefs[0], missingRefs[1]), 0600)
	script, err := os.ReadFile(f.b.cfg.OpBin)
	if err != nil {
		t.Fatal(err)
	}
	missing := fmt.Sprintf("item:*) case \"$3\" in %s|%s) echo \"private isn't an item in vault\" >&2; exit 1;; esac\n        if", missingItems[0], missingItems[1])
	putFile(t, f.b.cfg.OpBin, strings.Replace(string(script), "item:*) if", missing, 1), 0700)

	key := f.key()
	refs := append([]string{testRef}, missingRefs...)
	var ids []string
	for _, ref := range refs {
		res := <-f.request(ref, 0)
		wantWord(t, res, "not_approved")
		if res.RequestID == "" {
			t.Fatalf("no pending ID for %s", ref)
		}
		ids = append(ids, res.RequestID)
	}
	for _, withArm := range []bool{false, true} {
		selection := map[string]any{"approve": ids}
		// A sealed approve-only selection loads the key to verify, so the
		// valid row passes either way.
		wantFailures := ids[1:]
		if withArm {
			selection["arm"] = "1h"
		}
		w := f.page("/api/begin", selection)
		if w.Code != http.StatusOK {
			t.Fatalf("begin: %d %s", w.Code, w.Body.String())
		}
		w = f.finish(key, w, nil)
		var response struct {
			FailedRequestIDs []string `json:"failedRequestIds"`
		}
		if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &response) != nil ||
			!slices.Equal(response.FailedRequestIDs, wantFailures) || strings.Contains(w.Body.String(), "private item") {
			t.Fatalf("finish: %d %s, want failed IDs %v", w.Code, w.Body.String(), wantFailures)
		}
		if f.b.grants.Armed() != withArm || f.b.seal.Unlocked() != withArm {
			t.Fatalf("unexpected unlock state after refusal with arm=%v", withArm)
		}
		if got := len(f.b.store.Pending()); got != len(refs) {
			t.Fatalf("pending count = %d, want %d", got, len(refs))
		}
		for _, row := range f.b.store.Pending() {
			if row.VerifiedRef != (row.ID == ids[0]) {
				t.Fatalf("refused batch: row %s verified=%v", row.ID, row.VerifiedRef)
			}
		}
		for _, ref := range refs {
			if f.b.store.IsApprovedAccount("/example", ref, "example") {
				t.Fatalf("refused batch recorded an approval for %s", ref)
			}
		}
	}
	f.approve(key, map[string]any{"approve": ids[:1]}, nil)
	wantValue(t, <-f.request(testRef, 0))
}

func TestLockedReferenceRequiresPersistedVaultInventory(t *testing.T) {
	f := newFixture(t)
	ref := "op://" + strings.Repeat("z", 26) + "/" + testItem + "/password"
	putFile(t, f.manifest, fmt.Sprintf(`{"secrets":[%q,%q]}`, testRef, ref), 0600)
	f.stop()
	f.start()
	res := <-f.request(ref, 0)
	wantWord(t, res, "not_found")
	if res.RequestID != "" || res.Detail != "could not verify the 1Password reference" || len(f.b.store.Pending()) != 0 {
		t.Fatalf("vault outside persisted inventory: %+v", res)
	}
	res = <-f.request(testRef, 0)
	wantWord(t, res, "not_approved")
	if rows := f.b.store.Pending(); len(rows) != 1 || rows[0].ID != res.RequestID || rows[0].VerifiedRef {
		t.Fatalf("vault in persisted inventory did not produce an unverified row: %+v", rows)
	}
}
