package cfmint

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/store"
)

// EgressTTL is how long a learned public address is trusted before the next
// serve asks again.
const EgressTTL = 5 * time.Minute

// errPublicIPChanged is what a per-change token's caller is told when this
// host's address moved after the token was minted. A change is minted once
// (ruling F16), so the token is deleted and not replaced.
var errPublicIPChanged = &Error{"mint_failed", "this host's public IP changed; request a new change"}

// egressFilter reports whether tokens minted for a caller from origin are
// filtered to this host's address: only for local callers ("" origin), whose
// traffic leaves from here.
func egressFilter(mc config.CFMinter, origin string) bool { return mc.MintedEgress && origin == "" }

// egressIP is this host's public address, from the cache while it is under
// EgressTTL old. It never runs under m.mu: the probe is a network call. A
// failed probe is not cached, and there is no fallback address.
func (m *Manager) egressIP(ctx context.Context) (netip.Addr, *Error) {
	now := m.d.Now()
	m.egMu.Lock()
	if m.egOK && now.Sub(m.egAt) < EgressTTL {
		a := m.egIP
		m.egMu.Unlock()
		return a, nil
	}
	m.egMu.Unlock()
	fail := func(cause string) (netip.Addr, *Error) {
		return netip.Addr{}, &Error{"mint_failed", "cannot learn this host's public IP: " + cause}
	}
	if m.d.Egress == nil {
		return fail("no probe is configured")
	}
	a, err := m.d.Egress(ctx)
	if err != nil {
		return fail(err.Error())
	}
	if !a.IsValid() {
		return fail("the probe returned no address")
	}
	a = a.Unmap()
	m.egMu.Lock()
	m.egIP, m.egAt, m.egOK = a, now, true
	m.egMu.Unlock()
	return a, nil
}

// mintFilter is the client IP filter for a token minted for a caller from
// origin: the configured CIDRs, or this host's address as /32 or /128, or
// none. ip is the address for CFToken.IP, "" unless the filter is egress.
// When egress is configured and the address cannot be learned the answer is
// an error: opgate never mints unfiltered as a fallback.
func (m *Manager) mintFilter(ctx context.Context, mc config.CFMinter, origin string) (cidrs []string, ip string, err *Error) {
	if len(mc.MintedIP) > 0 {
		return slices.Clone(mc.MintedIP), "", nil
	}
	if !egressFilter(mc, origin) {
		return nil, "", nil
	}
	a, perr := m.egressIP(ctx)
	if perr != nil {
		return nil, "", perr
	}
	return []string{netip.PrefixFrom(a, a.BitLen()).String()}, a.String(), nil
}

// egressMoved reports whether a token recorded with address recIP is no
// longer valid for this host: its filter was set from egress and the
// address is now another. A token with no egress filter is never moved. A
// probe that fails is an error, not "unchanged".
func (m *Manager) egressMoved(ctx context.Context, mc config.CFMinter, origin, recIP string) (bool, *Error) {
	if recIP == "" || !egressFilter(mc, origin) {
		return false, nil
	}
	a, err := m.egressIP(ctx)
	if err != nil {
		return false, err
	}
	return a.String() != recIP, nil
}

// ipStale reports, from the cache alone, that t's egress filter no longer
// matches the address last learned. Current and ChangeCurrent use it, so a
// serve never hands out a token another caller has seen go stale.
func (m *Manager) ipStale(t store.CFToken) bool {
	if t.IP == "" {
		return false
	}
	m.egMu.Lock()
	defer m.egMu.Unlock()
	return m.egOK && m.egIP.String() != t.IP
}

// retire deletes tokens that were marked Deleting under a project's turn.
// It takes the pass lock, which Reconcile holds while it waits for a turn,
// so callers run it after releasing theirs.
func (m *Manager) retire(ctx context.Context, recs []store.CFToken, why string) {
	if len(recs) == 0 {
		return
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discardTimeout)
	defer cancel()
	m.pass.Lock()
	defer m.pass.Unlock()
	present := map[string]bool{}
	for _, t := range m.d.Store.CF().Tokens {
		present[t.ID] = true
	}
	for minter, rs := range m.byMinter(slices.DeleteFunc(slices.Clone(recs), func(t store.CFToken) bool { return !present[t.ID] })) {
		m.deleteAll(dctx, minter, rs, why)
	}
}

// markDeleting makes recs unservable at once, with no network call, and
// returns them for retire.
func (m *Manager) markDeleting(recs ...store.CFToken) {
	ids := map[string]bool{}
	for _, t := range recs {
		ids[t.ID] = true
	}
	_ = m.d.Store.UpdateCF(func(s *store.CFState) error {
		for i := range s.Tokens {
			if ids[s.Tokens[i].ID] {
				s.Tokens[i].Deleting = true
			}
		}
		return nil
	})
}
