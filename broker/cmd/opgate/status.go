package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// statusJSON is the daemon's status answer: grants.Status plus setup work
// still pending.
type statusJSON struct {
	Arm, Open  time.Time
	OpenSets   []string
	RemoteOpen map[string]struct {
		Until time.Time
		Sets  []string
	}
	Items   map[string]time.Time
	Budgets map[string]int
	Pending []string `json:"pending"`
}

// formatStatus turns the daemon's JSON status into plain lines in local
// time. Unset times print as "off" and are never shown as zero dates.
func formatStatus(raw string) (string, error) {
	var s statusJSON
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return "", fmt.Errorf("unreadable status: %w", err)
	}
	at := func(t time.Time) string { return "until " + t.Local().Format("2006-01-02 15:04 MST") }
	var b strings.Builder
	if s.Arm.IsZero() {
		b.WriteString("Arm: off\n")
	} else {
		fmt.Fprintf(&b, "Arm: %s\n", at(s.Arm))
	}
	if s.Open.IsZero() {
		b.WriteString("Open: off\n")
	} else {
		sets := slices.Sorted(slices.Values(s.OpenSets))
		fmt.Fprintf(&b, "Open: %s (sets: %s)\n", at(s.Open), strings.Join(sets, ", "))
	}
	for _, name := range slices.Sorted(maps.Keys(s.RemoteOpen)) {
		w := s.RemoteOpen[name]
		if w.Until.IsZero() {
			continue
		}
		sets := slices.Sorted(slices.Values(w.Sets))
		fmt.Fprintf(&b, "Open for %s: %s (sets: %s)\n", name, at(w.Until), strings.Join(sets, ", "))
	}
	names := make([]string, 0, len(s.Items))
	for n := range s.Items {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		if s.Items[n].IsZero() {
			continue
		}
		fmt.Fprintf(&b, "Item %s: %s", n, at(s.Items[n]))
		if uses, ok := s.Budgets[n]; ok {
			fmt.Fprintf(&b, ", %d uses left", uses)
		}
		b.WriteString("\n")
	}
	for _, p := range s.Pending {
		b.WriteString(p + "\n")
	}
	return b.String(), nil
}
