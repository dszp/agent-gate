package client

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/rpc"
)

// until says when an unlock or token ends, in local time, naming the day
// when it is not today.
func until(t, now time.Time) string {
	t, now = t.Local(), now.Local()
	if y, m, d := t.Date(); y == now.Year() && m == now.Month() && d == now.Day() {
		return "until " + t.Format("15:04")
	}
	return "until " + t.Format("Mon 15:04")
}

// formatGitHub is status's GitHub lines: the live tokens and when their
// windows end. With no minter configured there is no line at all.
func formatGitHub(on bool, tokens []rpc.GHStatus, now time.Time) string {
	if !on {
		return ""
	}
	var b strings.Builder
	switch len(tokens) {
	case 0:
		b.WriteString("GitHub: off\n")
	case 1:
		b.WriteString("GitHub: 1 token\n")
	default:
		fmt.Fprintf(&b, "GitHub: %d tokens\n", len(tokens))
	}
	for _, t := range tokens {
		name := t.Project
		if t.Kind == "change" {
			name = t.Change
		}
		fmt.Fprintf(&b, "  %s %s\n", clean(name), until(t.Until, now))
	}
	return b.String()
}

// FormatStatus renders a status answer as plain lines in local time, one
// per kind of unlock. Anything not unlocked prints "off"; zero times are
// never shown. kinds maps item names to their config kind, so SSH groups
// get their own line; an item of unknown kind is listed under Items. modes
// maps every configured item to its mode: locked window and budget items
// are listed as requestable, per-use items on a line of their own.
func FormatStatus(st grants.Status, kinds, modes map[string]string, cfOn bool, cf []rpc.CFStatus, cfCleanup int, now time.Time) string {
	at := func(t time.Time) string { return until(t, now) }
	var b strings.Builder
	line := func(label string, parts []string) {
		if len(parts) == 0 {
			fmt.Fprintf(&b, "%s: off\n", label)
			return
		}
		fmt.Fprintf(&b, "%s: %s\n", label, strings.Join(parts, ", "))
	}
	if st.Arm.IsZero() {
		line("Daily arm", nil)
	} else {
		line("Daily arm", []string{"on " + at(st.Arm)})
	}
	if st.Open.IsZero() {
		line("Open access", nil)
	} else {
		line("Open access", []string{strings.Join(slices.Sorted(slices.Values(st.OpenSets)), ", ") + " " + at(st.Open)})
	}
	var items, ssh []string
	for _, name := range slices.Sorted(maps.Keys(st.Items)) {
		until := st.Items[name]
		if until.IsZero() {
			continue
		}
		text := name + " " + at(until)
		if uses, ok := st.Budgets[name]; ok {
			text += fmt.Sprintf(" (%d uses left)", uses)
		}
		if kinds[name] == "ssh-group" {
			ssh = append(ssh, text)
		} else {
			items = append(items, text)
		}
	}
	line("Items", items)
	line("SSH groups", ssh)
	var locked, perUse []string
	for _, name := range slices.Sorted(maps.Keys(modes)) {
		label := name
		switch kinds[name] {
		case "ssh-group":
			label += " (SSH group)"
		case "git-sign":
			label += " (git signing)"
		}
		switch {
		case modes[name] == "per-use":
			perUse = append(perUse, label)
		case st.Items[name].IsZero():
			locked = append(locked, label)
		}
	}
	if len(locked) > 0 {
		fmt.Fprintf(&b, "Locked, request with opgate request-unlock <name>: %s\n", strings.Join(locked, ", "))
	}
	if len(perUse) > 0 {
		fmt.Fprintf(&b, "Per-use, queued for approval on each use: %s\n", strings.Join(perUse, ", "))
	}
	if cfOn {
		// Same place in the output as the other unlock kinds, after the
		// per-use list; with no minter configured there is no line at all.
		switch len(cf) {
		case 0:
			b.WriteString("Cloudflare: off\n")
		case 1:
			b.WriteString("Cloudflare: 1 token\n")
		default:
			fmt.Fprintf(&b, "Cloudflare: %d tokens\n", len(cf))
		}
		for _, t := range cf {
			name := t.Project
			if t.Kind == "change" {
				name = t.Change
			}
			fmt.Fprintf(&b, "  %s %s\n", clean(name), at(t.Expires))
		}
		switch {
		case cfCleanup == 1:
			b.WriteString("  1 token awaiting cleanup: deleted when the seal next opens\n")
		case cfCleanup > 1:
			fmt.Fprintf(&b, "  %d tokens awaiting cleanup: deleted when the seal next opens\n", cfCleanup)
		}
	}
	return b.String()
}
