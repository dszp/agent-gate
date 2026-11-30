package daemon

import (
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/audit"
)

// Final review I5: refused requests are rate-limited per UID and the
// suppressed count is recorded, so a refusal flood cannot rotate the log.
func TestRefusalFloodIsRateLimitedPerUID(t *testing.T) {
	f := newFixture(t)
	for range refusalsPerMinute + 50 {
		f.b.mu.Lock()
		f.b.logRefusal(audit.Event{Type: "refused", Result: "refused", Caller: &audit.Caller{UID: 4242}})
		f.b.mu.Unlock()
	}
	f.b.mu.Lock()
	f.b.logRefusal(audit.Event{Type: "refused", Result: "refused", Caller: &audit.Caller{UID: 4343}})
	// Open the next window for 4242 to flush its count.
	f.b.refusals[4242].start = f.b.refusals[4242].start.Add(-61e9)
	f.b.logRefusal(audit.Event{Type: "refused", Result: "refused", Caller: &audit.Caller{UID: 4242}})
	f.b.mu.Unlock()
	events, err := f.b.audit.Tail(1000)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[int]int{}
	summary := ""
	for _, e := range events {
		if e.Type == "refused" && e.Caller != nil {
			counts[e.Caller.UID]++
		}
		if e.Type == "refused-summary" {
			summary = e.Detail
		}
	}
	if counts[4242] != refusalsPerMinute+1 || counts[4343] != 1 || !strings.HasPrefix(summary, "50 similar refusals suppressed") {
		t.Fatalf("counts %v, summary %q", counts, summary)
	}
}
