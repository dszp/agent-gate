// Package notify sends owner notifications (Pushover) when an approval is
// waiting. Callers pass only project, ref/action and reason; secret values
// never reach this package.
package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/grants"
)

const (
	defaultEndpoint = "https://api.pushover.net/1/messages.json"
	coalesceWindow  = 60 * time.Second
	defaultMax      = 10
	defaultWindow   = 10 * time.Minute
	maxTitle        = 100
	maxMessage      = 1024
	urlTitle        = "Open opgate"
)

// ErrNoToken means the Pushover app token is unavailable (sealed, missing or
// empty). Nothing was sent; the caller audits "notify-skipped".
var ErrNoToken = errors.New("notify: pushover token unavailable")

// Pushover posts notifications to the Pushover API. The zero values of
// Endpoint, NotifyMax and NotifyWindow select the defaults (the public API,
// 10 sends per 10 minutes). Safe for concurrent use.
type Pushover struct {
	Endpoint     string
	Token        func() ([]byte, error)
	User         string
	Clock        grants.Clock
	NotifyMax    int
	NotifyWindow time.Duration

	mu       sync.Mutex
	client   *http.Client
	lastSent map[string]time.Time // coalesce key -> last send attempt
	sends    []time.Time          // attempts inside the global window
	dropped  int                  // suppressed since the last send
}

// Pending notifies that an approval is waiting. waiting=true sends priority 1
// and bypasses per-project coalescing (the global limit still applies).
// A suppressed notification returns nil.
func (p *Pushover) Pending(project, what, reason, link string, waiting bool, onSent ...func()) error {
	proj := baseName(clean(project))
	title := "opgate: " + proj
	msg := clean(what) + "\nReason: " + clean(reason)
	return p.notify("p:"+proj, title, msg, link, waiting, onSent)
}

// Expiring notifies that a grant labelled label expires at the given time.
func (p *Pushover) Expiring(label string, at time.Time, link string, onSent ...func()) error {
	l := clean(label)
	return p.notify("e:"+l, "opgate: grant expiring", l+" expires at "+at.UTC().Format(time.RFC3339), link, false, onSent)
}

func (p *Pushover) notify(key, title, msg, link string, priority1 bool, onSent []func()) error {
	tok, err := p.Token()
	if err != nil || len(tok) == 0 {
		return ErrNoToken
	}

	now := p.Clock.Now()
	p.mu.Lock()
	if p.lastSent == nil {
		p.lastSent = map[string]time.Time{}
	}
	if !priority1 {
		if last, ok := p.lastSent[key]; ok && now.Sub(last) < coalesceWindow {
			p.dropped++
			p.mu.Unlock()
			return nil
		}
	}
	max, win := p.NotifyMax, p.NotifyWindow
	if max <= 0 {
		max = defaultMax
	}
	if win <= 0 {
		win = defaultWindow
	}
	kept := p.sends[:0]
	for _, s := range p.sends {
		if now.Sub(s) < win {
			kept = append(kept, s)
		}
	}
	p.sends = kept
	if len(p.sends) >= max {
		p.dropped++
		p.mu.Unlock()
		return nil
	}
	p.sends = append(p.sends, now)
	p.lastSent[key] = now
	pending := p.dropped
	p.dropped = 0
	p.mu.Unlock()

	suffix := ""
	if pending > 0 {
		suffix = fmt.Sprintf("\n(+%d more)", pending)
	}
	msg = truncRunes(msg, maxMessage-utf8.RuneCountInString(suffix)) + suffix

	pri := "0"
	if priority1 {
		pri = "1"
	}
	form := url.Values{
		"token":     {string(tok)},
		"user":      {p.User},
		"title":     {truncRunes(title, maxTitle)},
		"message":   {msg},
		"url":       {link},
		"url_title": {urlTitle},
		"priority":  {pri},
	}
	if err := p.post(form); err != nil {
		p.mu.Lock()
		p.dropped += pending
		p.mu.Unlock()
		return err
	}
	for _, sent := range onSent {
		sent()
	}
	return nil
}

func (p *Pushover) http() *http.Client {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client == nil {
		p.client = &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return p.client
}

func (p *Pushover) post(form url.Values) error {
	ep := p.Endpoint
	if ep == "" {
		ep = defaultEndpoint
	}
	req, err := http.NewRequest(http.MethodPost, ep, strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("notify: build request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.http().Do(req)
	if err != nil {
		// url.Error carries only the method and endpoint, never the form body.
		return fmt.Errorf("notify: pushover request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var r struct {
		Status int      `json:"status"`
		Errors []string `json:"errors"`
	}
	_ = json.Unmarshal(body, &r)
	if resp.StatusCode == http.StatusOK && r.Status == 1 {
		return nil
	}
	detail := ""
	if len(r.Errors) > 0 {
		detail = ": " + clean(strings.Join(r.Errors, "; "))
	}
	return fmt.Errorf("notify: pushover returned HTTP %d%s", resp.StatusCode, detail)
}

// clean trims s, turns whitespace controls into spaces and drops all other
// control and Unicode Cf characters (bidi overrides, zero-width marks).
func clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError:
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func baseName(project string) string {
	b := filepath.Base(project)
	if b == "." || b == string(filepath.Separator) || b == "" {
		return "unknown"
	}
	return b
}

func truncRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:n]))
}
