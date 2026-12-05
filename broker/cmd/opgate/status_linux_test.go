//go:build linux

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/daemon"
)

const lockedStatus = `{
  "Arm": "0001-01-01T00:00:00Z",
  "Open": "0001-01-01T00:00:00Z",
  "OpenSets": null,
  "Items": {},
  "Budgets": {},
  "pending": ["pending: token for set example/sensitive not enrolled"]
}
`

func statusOut(t *testing.T, raw string, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := admin(append([]string{"status"}, args...), strings.NewReader(""), &stdout, &stderr, func(r daemon.AdminRequest) daemon.AdminResponse {
		if r.Op != "status" || len(r.Args) != 0 {
			t.Fatalf("request %#v", r)
		}
		return daemon.AdminResponse{Out: raw}
	})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	return stdout.String()
}

func TestStatusPlainLinesOmitZeroTimes(t *testing.T) {
	old := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = old })
	got := statusOut(t, lockedStatus)
	want := "Arm: off\nOpen: off\npending: token for set example/sensitive not enrolled\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	active := `{"Arm":"2026-11-30T14:05:00Z","Open":"2026-11-30T12:00:00Z","OpenSets":["shared","project"],
"Items":{"deploy":"2026-11-30T13:00:00Z","api":"2026-11-30T15:30:00Z"},"Budgets":{"api":3}}`
	got = statusOut(t, active)
	want = "Arm: until 2026-11-30 14:05 UTC\n" +
		"Open: until 2026-11-30 12:00 UTC (sets: project, shared)\n" +
		"Item api: until 2026-11-30 15:30 UTC, 3 uses left\n" +
		"Item deploy: until 2026-11-30 13:00 UTC\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(got, "0001") {
		t.Fatal("zero time printed")
	}
}

func TestStatusJSONUnchanged(t *testing.T) {
	if got := statusOut(t, lockedStatus, "--json"); got != lockedStatus {
		t.Fatalf("--json changed the output: %q", got)
	}
}

// The owner's status lists each remote machine's open window after this
// host's, by name.
func TestStatusListsRemoteWindows(t *testing.T) {
	old := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = old })
	raw := `{"Arm":"0001-01-01T00:00:00Z","Open":"0001-01-01T00:00:00Z","OpenSets":null,
"RemoteOpen":{"mac-two":{"Until":"2026-11-30T13:00:00Z","Sets":["shared"]},"mac-dev":{"Until":"2026-11-30T12:00:00Z","Sets":["shared","project"]}},
"Items":{},"Budgets":{}}`
	want := "Arm: off\nOpen: off\nOpen for mac-dev: until 2026-11-30 12:00 UTC (sets: project, shared)\nOpen for mac-two: until 2026-11-30 13:00 UTC (sets: shared)\n"
	if got := statusOut(t, raw); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}
