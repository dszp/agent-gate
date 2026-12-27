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

// errFilterChanged is the same for a config reload that changed minted_ip.
var errFilterChanged = &Error{"mint_failed", "this minter's IP filter changed; request a new change"}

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
	// A probe that started before the cached one must not replace it: it may
	// have finished last with an older answer.
	m.egMu.Lock()
	if !m.egOK || !now.Before(m.egAt) {
		m.egIP, m.egAt, m.egOK = a, now, true
	}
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

// filterMoved reports whether t's recorded filter is no longer the one a
// token minted now for a caller from origin would get: this host's address
// moved, or a config reload changed minted_ip (tightened, loosened or
// replaced). byConfig says which. A probe that fails is an error, not
// "unchanged".
func (m *Manager) filterMoved(ctx context.Context, mc config.CFMinter, origin string, t store.CFToken) (moved, byConfig bool, err *Error) {
	want, _, err := m.mintFilter(ctx, mc, origin)
	if err != nil {
		return false, false, err
	}
	if slices.Equal(recordedFilter(t), want) {
		return false, false, nil
	}
	return true, !(t.IP != "" && egressFilter(mc, origin)), nil
}

// staticFilterMatches reports, with no probe, that t carries exactly the
// filter minted_ip names for origin: only then may a serve skip the check.
func staticFilterMatches(mc config.CFMinter, origin string, t store.CFToken) bool {
	return !egressFilter(mc, origin) && t.IP == "" && slices.Equal(t.Filter, mc.MintedIP)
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
func (m *Manager) markDeleting(recs ...store.CFToken) *Error {
	ids := map[string]bool{}
	for _, t := range recs {
		ids[t.ID] = true
	}
	if err := m.d.Store.UpdateCF(func(s *store.CFState) error {
		for i := range s.Tokens {
			if ids[s.Tokens[i].ID] {
				s.Tokens[i].Deleting = true
			}
		}
		return nil
	}); err != nil {
		return &Error{"unavailable", "the Cloudflare token records could not be written"}
	}
	return nil
}

// StaleIP reports whether token record recordID is filtered to an address
// this host no longer has, as far as the cache knows. The daemon asks when
// Current or ChangeCurrent say no, to give the caller the real reason.
func (m *Manager) StaleIP(recordID string) bool {
	for _, t := range m.d.Store.CF().Tokens {
		if t.ID == recordID {
			return m.ipStale(t)
		}
	}
	return false
}

// recordedFilter is the client IP filter t was minted with.
func recordedFilter(t store.CFToken) []string {
	if len(t.Filter) == 0 && t.IP != "" {
		// Recorded before Filter existed: its filter was this address alone.
		if a, err := netip.ParseAddr(t.IP); err == nil {
			return []string{netip.PrefixFrom(a, a.BitLen()).String()}
		}
	}
	return t.Filter
}

// sameFilter reports whether two IP filters admit the same addresses as
// written: each entry is compared as a prefix, a bare address as its
// single-address prefix, so a filter Cloudflare echoes back in another
// spelling still matches. An entry that parses as neither compares as text.
func sameFilter(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, s := range in {
			if p, err := netip.ParsePrefix(s); err == nil {
				s = p.Masked().String()
			} else if a, err := netip.ParseAddr(s); err == nil {
				s = netip.PrefixFrom(a, a.BitLen()).String()
			}
			out = append(out, s)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}
