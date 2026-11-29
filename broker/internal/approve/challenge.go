package approve

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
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
	ErrUnknown = errors.New("approve: unknown challenge")
	ErrExpired = errors.New("approve: challenge expired")
	ErrReused  = errors.New("approve: challenge already used")
)

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now() }

type pendingChallenge struct {
	p      Payload
	issued time.Time
	exp    time.Time
}

// Challenges holds outstanding approval challenges. A challenge is
// base64url(SHA-256(Canonical(payload))); Take consumes it exactly once.
type Challenges struct {
	clock grants.Clock

	mu    sync.Mutex
	open  map[string]pendingChallenge
	taken map[string]time.Time // recently consumed, so reuse reports ErrReused
}

// NewChallenges returns an empty store. A nil clock uses the system clock.
func NewChallenges(clock grants.Clock) *Challenges {
	if clock == nil {
		clock = sysClock{}
	}
	return &Challenges{clock: clock, open: map[string]pendingChallenge{}, taken: map[string]time.Time{}}
}

// Issue validates p, stores it, and returns its challenge. It returns "" for
// an invalid payload (see Payload.Validate). At most 256 challenges stay
// outstanding; issuing beyond that evicts the oldest. Two payloads with equal
// canonical bytes share a challenge, so callers must put a fresh Nonce in
// every payload.
func (c *Challenges) Issue(p Payload) string {
	if p.Validate() != nil {
		return ""
	}
	sum := sha256.Sum256(Canonical(p))
	id := base64.RawURLEncoding.EncodeToString(sum[:])
	now := c.clock.Now()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweep(now)
	if _, exists := c.open[id]; !exists && len(c.open) >= maxOutstand {
		var oldest string
		var oldestAt time.Time
		for k, v := range c.open {
			if oldest == "" || v.issued.Before(oldestAt) {
				oldest, oldestAt = k, v.issued
			}
		}
		delete(c.open, oldest)
	}
	c.open[id] = pendingChallenge{p: p, issued: now, exp: now.Add(challengeTTL)}
	return id
}

// Take consumes a challenge. The entry is deleted on first use whether or
// not it had expired.
func (c *Challenges) Take(challenge string) (Payload, error) {
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweep(now)
	e, ok := c.open[challenge]
	if !ok {
		if _, was := c.taken[challenge]; was {
			return Payload{}, ErrReused
		}
		return Payload{}, ErrUnknown
	}
	delete(c.open, challenge)
	if now.After(e.exp) || (!e.p.Exp.IsZero() && now.After(e.p.Exp)) {
		return Payload{}, ErrExpired
	}
	if len(c.taken) >= maxTakenKept {
		var oldest string
		var oldestAt time.Time
		for k, v := range c.taken {
			if oldest == "" || v.Before(oldestAt) {
				oldest, oldestAt = k, v
			}
		}
		delete(c.taken, oldest)
	}
	c.taken[challenge] = now
	return e.p, nil
}

// sweep drops expired outstanding entries (they become ErrUnknown) and
// taken-markers older than takenMemory. Caller holds c.mu.
func (c *Challenges) sweep(now time.Time) {
	for k, v := range c.open {
		if now.Sub(v.exp) > takenMemory { // keep recently expired so Take can say ErrExpired
			delete(c.open, k)
		}
	}
	for k, at := range c.taken {
		if now.Sub(at) > takenMemory {
			delete(c.taken, k)
		}
	}
}
