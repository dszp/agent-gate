package client

import (
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

func TestFormatStatusPlainLines(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.Local)
	if got, want := FormatStatus(grants.Status{}, nil, nil, false, nil, 0, now), "Daily arm: off\nOpen access: off\nItems: off\nSSH groups: off\n"; got != want {
		t.Fatalf("all off:\n%s\nwant\n%s", got, want)
	}
	st := grants.Status{
		Arm: now.Add(11*time.Hour + 11*time.Minute), Open: now.Add(3*time.Hour + 20*time.Minute), OpenSets: []string{"shared", "project"},
		Items:   map[string]time.Time{"ansible-vault": now.Add(3*time.Hour + 40*time.Minute), "deploy": now.Add(14 * time.Hour), "api": now.Add(time.Hour)},
		Budgets: map[string]int{"api": 2},
	}
	want := "Daily arm: on until 23:11\n" +
		"Open access: project, shared until 15:20\n" +
		"Items: ansible-vault until 15:40, api until 13:00 (2 uses left)\n" +
		"SSH groups: deploy until " + now.Add(14*time.Hour).Format("Mon 15:04") + "\n"
	if got := FormatStatus(st, map[string]string{"deploy": "ssh-group", "ansible-vault": "op-ref", "api": "op-ref"}, nil, false, nil, 0, now); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestFormatStatusListsLockedAndPerUseItems(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.Local)
	st := grants.Status{Items: map[string]time.Time{"open-item": now.Add(time.Hour)}}
	kinds := map[string]string{"open-item": "op-ref", "vault": "op-ref", "agents": "ssh-group", "prod": "ssh-group", "tags": "git-sign"}
	modes := map[string]string{"open-item": "window", "vault": "budget", "agents": "window", "prod": "per-use", "tags": "per-use"}
	want := "Daily arm: off\nOpen access: off\n" +
		"Items: open-item until 13:00\nSSH groups: off\n" +
		"Locked, request with opgate request-unlock <name>: agents (SSH group), vault\n" +
		"Per-use, queued for approval on each use: prod (SSH group), tags (git signing)\n"
	if got := FormatStatus(st, kinds, modes, false, nil, 0, now); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestStatusCFLine(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.Local)
	base := "Daily arm: off\nOpen access: off\nItems: off\nSSH groups: off\n"
	// No minter configured: no Cloudflare line at all.
	if got := FormatStatus(grants.Status{}, nil, nil, false, nil, 0, now); got != base {
		t.Fatalf("not configured:\n%s", got)
	}
	if got := FormatStatus(grants.Status{}, nil, nil, true, nil, 0, now); got != base+"Cloudflare: off\n" {
		t.Fatalf("configured, no tokens:\n%s", got)
	}
	cf := []rpc.CFStatus{
		{Kind: "daily", Project: "/work/site", Minter: "main", Expires: now.Add(2 * time.Hour)},
		{Kind: "change", Change: "chg-1", Minter: "main", Expires: now.Add(26 * time.Hour)},
	}
	want := base + "Cloudflare: 2 tokens\n  /work/site until 14:00\n  chg-1 until " + now.Add(26*time.Hour).Format("Mon 15:04") + "\n"
	if got := FormatStatus(grants.Status{}, nil, nil, true, cf, 0, now); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if got := FormatStatus(grants.Status{}, nil, nil, true, cf[:1], 0, now); got != base+"Cloudflare: 1 token\n  /work/site until 14:00\n" {
		t.Fatalf("one token:\n%s", got)
	}
}

// Tokens that wait for the seal to open before they can be deleted are
// counted after the live ones.
func TestFormatStatusCountsCFCleanup(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	got := FormatStatus(grants.Status{}, nil, nil, true, nil, 2, now)
	if !strings.HasSuffix(got, "Cloudflare: off\n  2 tokens awaiting cleanup: deleted when the seal next opens\n") {
		t.Fatalf("got\n%s", got)
	}
	got = FormatStatus(grants.Status{}, nil, nil, true, nil, 1, now)
	if !strings.HasSuffix(got, "  1 token awaiting cleanup: deleted when the seal next opens\n") {
		t.Fatalf("got\n%s", got)
	}
}
