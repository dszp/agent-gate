package client

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/dszp/agent-gate/broker/internal/grants"
)

// FormatStatus renders a status answer as plain lines in local time, one
// per kind of unlock. Anything not unlocked prints "off"; zero times are
// never shown. kinds maps item names to their config kind, so SSH groups
// get their own line; an item of unknown kind is listed under Items.
func FormatStatus(st grants.Status, kinds map[string]string, now time.Time) string {
	at := func(t time.Time) string {
		t, now := t.Local(), now.Local()
		if y, m, d := t.Date(); y == now.Year() && m == now.Month() && d == now.Day() {
			return "until " + t.Format("15:04")
		}
		return "until " + t.Format("Mon 15:04")
	}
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
	return b.String()
}
