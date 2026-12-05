package daemon

import (
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/grants"
)

func (b *broker) markUse(label string) {
	b.recentUse[label] = time.Now()
	b.wake()
}

// warnExpiring schedules one warning per grant expiry if it was used during
// the preceding hour. It returns the next warning time, if any.
func (b *broker) warnExpiring() time.Time {
	if b.cfg.PushoverUser == "" || len(b.cfg.Origins) == 0 {
		return time.Time{}
	}
	st := b.grants.Snapshot()
	active := st.Items
	active["arm"], active["open"] = st.Arm, st.Open
	// markUse labels a remote window by its lease target name.
	for name, w := range st.RemoteOpen {
		active[grants.OpenTier(name).Name] = w.Until
	}
	now := time.Now()
	var next time.Time
	for label, last := range b.recentUse {
		exp := active[label]
		if exp.IsZero() || now.Sub(last) >= time.Hour {
			delete(b.recentUse, label)
			delete(b.warned, label)
			continue
		}
		if b.warned[label].Equal(exp) {
			continue
		}
		at := exp.Add(-30 * time.Minute)
		if now.Before(at) {
			if at.Sub(last) < time.Hour && (next.IsZero() || at.Before(next)) {
				next = at
			}
			continue
		}
		b.warned[label] = exp
		p, link := b.pusher, b.cfg.Origins[0].Origin
		b.sendNotification(audit.Event{Item: label}, func(sent func()) error { return p.Expiring(label, exp, link, sent) })

	}
	return next
}

// sendNotification bounds concurrent network and disk work while leaving the
// Pushover rate limits and cooldowns in the notifier.
func (b *broker) sendNotification(event audit.Event, send func(func()) error) {
	select {
	case b.notifySlots <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-b.notifySlots }()
		if b.ctx.Err() != nil {
			return
		}
		if err := send(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.ctx.Err() == nil {
				event.Type, event.Result = "notify-sent", "ok"
				b.log(event)
			}
		}); err != nil {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.ctx.Err() == nil {
				b.log(audit.Event{Type: "notify-skipped", Result: "skipped", Detail: "Pushover notification unavailable"})
			}
		}
	}()
}
