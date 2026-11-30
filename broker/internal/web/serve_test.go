package web

import (
	"net/http"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/store"
)

func TestServeStateFollowsProjectServingRules(t *testing.T) {
	arm := t0.Add(time.Hour)
	itemEnd := t0.Add(30 * time.Minute)
	items := config.Items{Items: map[string]config.Item{
		"db":    {Kind: "op-ref", Label: "Database", Ref: ref(itemID2, "password"), Mode: "budget", Projects: []string{"/p"}},
		"other": {Kind: "op-ref", Label: "Other", Ref: "op://" + vaultID + "/dddddddddddddddddddddddddd/x", Mode: "window", Projects: []string{"/q"}},
		"each":  {Kind: "op-ref", Label: "Each", Ref: "op://" + vaultID + "/eeeeeeeeeeeeeeeeeeeeeeeeee/x", Mode: "per-use", Projects: []string{"*"}},
	}}
	plain := store.Approval{Project: "/p", Ref: ref(itemID, "password")}
	for _, c := range []struct {
		name  string
		a     store.Approval
		names store.NameCache
		snap  grants.Status
		want  serveView
	}{
		{"armed", plain, store.NameCache{}, grants.Status{Arm: arm}, serveView{Served: true, Holds: []holdView{{What: "Daily arm", Until: stamp(arm)}}}},
		{"not armed", plain, store.NameCache{}, grants.Status{}, serveView{Locked: "Daily arm off"}},
		{"sensitive vault", plain, store.NameCache{SensitiveVaults: map[string]bool{vaultID: true}}, grants.Status{Arm: arm}, serveView{Locked: "sensitive vault without an item"}},
		{"item unlocked, no arm needed", store.Approval{Project: "/p", Ref: ref(itemID2, "password")}, store.NameCache{},
			grants.Status{Items: map[string]time.Time{"db": itemEnd}, Budgets: map[string]int{"db": 3}},
			serveView{Served: true, Holds: []holdView{{What: "Database", Until: stamp(itemEnd), UsesLeft: 3}}}},
		{"item locked", store.Approval{Project: "/p", Ref: ref(itemID2, "password")}, store.NameCache{}, grants.Status{Arm: arm}, serveView{Locked: "Database locked"}},
		{"project not listed", store.Approval{Project: "/p", Ref: "op://" + vaultID + "/dddddddddddddddddddddddddd/x"}, store.NameCache{},
			grants.Status{Items: map[string]time.Time{"other": itemEnd}}, serveView{Locked: "Other does not list this project"}},
		{"per-use", store.Approval{Project: "/p", Ref: "op://" + vaultID + "/eeeeeeeeeeeeeeeeeeeeeeeeee/x"}, store.NameCache{}, grants.Status{Arm: arm},
			serveView{Locked: "Each needs a one-time approval for each use"}},
	} {
		got := serveState(c.a, items, c.names, c.snap)
		if got.Served != c.want.Served || got.Locked != c.want.Locked || len(got.Holds) != len(c.want.Holds) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
			continue
		}
		for i := range got.Holds {
			if got.Holds[i] != c.want.Holds[i] {
				t.Errorf("%s: hold %d got %+v, want %+v", c.name, i, got.Holds[i], c.want.Holds[i])
			}
		}
	}
}

func TestStateCarriesServeLine(t *testing.T) {
	e := newEnv(t)
	if err := e.st.Approve(store.Approval{Project: "/p", Ref: ref(itemID, "password"), ApprovedAt: t0}); err != nil {
		t.Fatal(err)
	}
	var s struct {
		Approved []struct {
			Refs []struct {
				Serve serveView `json:"serve"`
			} `json:"refs"`
		} `json:"approved"`
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &s)
	if got := s.Approved[0].Refs[0].Serve; got.Served || got.Locked != "Daily arm off" {
		t.Fatalf("locked: %+v", got)
	}
	if err := e.gr.Apply(grants.Unlock{Arm: time.Hour}, map[string]config.Tier{"arm": {Max: 24 * time.Hour}}, nil); err != nil {
		t.Fatal(err)
	}
	e.json(e.do(http.MethodGet, "/api/state", nil), http.StatusOK, &s)
	if got := s.Approved[0].Refs[0].Serve; !got.Served || len(got.Holds) != 1 || got.Holds[0].What != "Daily arm" {
		t.Fatalf("armed: %+v", got)
	}
}
