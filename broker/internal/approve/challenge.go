package approve

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/dszp/agent-gate/broker/internal/grants"
)

const (
	challengeTTL = 2 * time.Minute
	takenMemory  = 10 * time.Minute
	maxOutstand  = 256
	maxTakenKept = 1024
)

var (
	ErrUnknown   = errors.New("approve: unknown challenge")
	ErrExpired   = errors.New("approve: challenge expired")
	ErrReused    = errors.New("approve: challenge already used")
	ErrCollision = errors.New("approve: challenge id already issued")
)

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now() }

type entry struct {
	p      Payload
	issued time.Time
	exp    time.Time
}

// table is one kind of challenge: outstanding entries plus a short memory of
// consumed ids. Approval and registration challenges live in separate tables
// so one kind can never be redeemed as the other. Caller holds Challenges.mu.
type table struct {
	open  map[string]entry
	taken map[string]time.Time
}

func newTable() *table { return &table{open: map[string]entry{}, taken: map[string]time.Time{}} }

// add stores e under id, evicting the oldest entry beyond maxOutstand. It
// refuses an id that is outstanding or was recently consumed, so a consumed
// challenge can never be revived.
func (t *table) add(id string, e entry) error {
	if _, ok := t.open[id]; ok {
		return ErrCollision
	}
	if _, ok := t.taken[id]; ok {
		return ErrCollision
	}
	if len(t.open) >= maxOutstand {
		var oldest string
		var oldestAt time.Time
		for k, v := range t.open {
			if oldest == "" || v.issued.Before(oldestAt) {
				oldest, oldestAt = k, v.issued
			}
		}
		delete(t.open, oldest)
	}
	t.open[id] = e
	return nil
}

func (t *table) take(id string, now time.Time) (Payload, error) {
	e, ok := t.open[id]
	if !ok {
		if _, was := t.taken[id]; was {
			return Payload{}, ErrReused
		}
		return Payload{}, ErrUnknown
	}
	delete(t.open, id)
	if now.After(e.exp) || (!e.p.Exp.IsZero() && now.After(e.p.Exp)) {
		return Payload{}, ErrExpired
	}
	if len(t.taken) >= maxTakenKept {
		var oldest string
		var oldestAt time.Time
		for k, v := range t.taken {
			if oldest == "" || v.Before(oldestAt) {
				oldest, oldestAt = k, v
			}
		}
		delete(t.taken, oldest)
	}
	t.taken[id] = now
	return e.p, nil
}

// sweep drops entries expired for longer than takenMemory (recently expired
// ones stay so take can say ErrExpired) and old taken-markers.
func (t *table) sweep(now time.Time) {
	for k, v := range t.open {
		if now.Sub(v.exp) > takenMemory {
			delete(t.open, k)
		}
	}
	for k, at := range t.taken {
		if now.Sub(at) > takenMemory {
			delete(t.taken, k)
		}
	}
}

// Challenges holds outstanding approval and registration challenges.
type Challenges struct {
	clock grants.Clock
	rand  io.Reader // crypto/rand; tests substitute a fixed stream

	mu  sync.Mutex
	app *table
	reg *table
}

// NewChallenges returns an empty store. A nil clock uses the system clock.
func NewChallenges(clock grants.Clock) *Challenges {
	if clock == nil {
		clock = sysClock{}
	}
	return &Challenges{clock: clock, rand: rand.Reader, app: newTable(), reg: newTable()}
}

func (c *Challenges) randomBytes() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(c.rand, b); err != nil {
		return nil, err
	}
	return b, nil
}

// Issue validates p and stores it. It overwrites p.Nonce with 32 random bytes
// (so the challenge is unique regardless of the caller), sets p.Exp to now+2m
// when zero and clamps it to at most now+2m. The challenge is
// base64url(SHA-256(Canonical(stored))); the stored payload is returned so
// the caller can show the owner exactly what the challenge covers. At most 256
// challenges stay outstanding; issuing beyond that evicts the oldest. An id
// already outstanding or recently consumed is refused (ErrCollision).
func (c *Challenges) Issue(p Payload) (string, Payload, error) {
	if err := p.Validate(); err != nil {
		return "", Payload{}, err
	}
	nonce, err := c.randomBytes()
	if err != nil {
		return "", Payload{}, err
	}
	now := c.clock.Now()
	p.Nonce = nonce
	if limit := now.Add(challengeTTL); p.Exp.IsZero() || p.Exp.After(limit) {
		p.Exp = limit
	}
	sum := sha256.Sum256(Canonical(p))
	id := base64.RawURLEncoding.EncodeToString(sum[:])

	c.mu.Lock()
	defer c.mu.Unlock()
	c.app.sweep(now)
	if err := c.app.add(id, entry{p: p, issued: now, exp: now.Add(challengeTTL)}); err != nil {
		return "", Payload{}, err
	}
	return id, p, nil
}

// Take consumes an approval challenge exactly once, deleting it whether or
// not it had expired. Call it only after Verifier.VerifyAssertion succeeded;
// taking first lets anyone who knows an id burn it with a junk signature.
func (c *Challenges) Take(challenge string) (Payload, error) {
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.app.sweep(now)
	return c.app.take(challenge, now)
}

// IssueRegistration returns a random single-use registration challenge valid
// for 2 minutes. It is redeemable only through TakeRegistration.
func (c *Challenges) IssueRegistration() (string, error) {
	b, err := c.randomBytes()
	if err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reg.sweep(now)
	if err := c.reg.add(id, entry{issued: now, exp: now.Add(challengeTTL)}); err != nil {
		return "", err
	}
	return id, nil
}

// TakeRegistration consumes a registration challenge exactly once.
func (c *Challenges) TakeRegistration(challenge string) error {
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reg.sweep(now)
	_, err := c.reg.take(challenge, now)
	return err
}
