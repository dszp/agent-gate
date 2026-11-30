package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ParseDuration accepts "30m", "4h", "1d", or a bare number meaning hours.
// It matches agent-gate's `unlock`. Zero and negative values are rejected.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	var unit time.Duration
	num := s
	switch last := s[len(s)-1]; last {
	case 'm':
		unit, num = time.Minute, s[:len(s)-1]
	case 'h':
		unit, num = time.Hour, s[:len(s)-1]
	case 'd':
		unit, num = 24*time.Hour, s[:len(s)-1]
	default:
		unit = time.Hour
	}
	n, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	d := time.Duration(n * float64(unit))
	if d <= 0 {
		return 0, fmt.Errorf("duration %q must be positive", s)
	}
	return d, nil
}

var chipSteps = []time.Duration{
	30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour,
	8 * time.Hour, 12 * time.Hour, 24 * time.Hour,
}

// Chips returns the approval-page duration chips: the standard steps up to
// max, plus def, sorted and de-duplicated.
func Chips(def, max time.Duration) []time.Duration {
	var out []time.Duration
	placed := false
	add := func(d time.Duration) {
		if len(out) > 0 && out[len(out)-1] == d {
			return
		}
		out = append(out, d)
	}
	for _, s := range chipSteps {
		if s > max {
			break
		}
		if !placed && def < s {
			add(def)
			placed = true
		}
		add(s)
		if s == def {
			placed = true
		}
	}
	if !placed {
		add(def)
	}
	return out
}
