package cfapi

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
)

// TraceURL is Cloudflare's trace endpoint. It is not documented; Egress
// reads the "ip=" line of its answer.
const TraceURL = "https://www.cloudflare.com/cdn-cgi/trace"

// traceMax bounds the trace answer. A real one is a few hundred bytes.
const traceMax = 4 << 10

// Egress asks the trace endpoint at url for this host's public address. A nil
// hc gets a client with the package timeout. An answer that is not 200, is
// over 4 KiB, or has no valid ip= line is an error: the caller never gets a
// guess.
func Egress(ctx context.Context, hc *http.Client, url string) (netip.Addr, error) {
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("trace request: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("trace request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("trace endpoint answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, traceMax+1))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("trace answer unreadable: %w", err)
	}
	if len(body) > traceMax {
		return netip.Addr{}, fmt.Errorf("trace answer is larger than 4 KiB")
	}
	sc := bufio.NewScanner(strings.NewReader(string(body)))
	for sc.Scan() {
		v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "ip=")
		if !ok {
			continue
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("trace ip= value is not an address")
		}
		return a.Unmap(), nil
	}
	return netip.Addr{}, fmt.Errorf("trace answer has no ip= line")
}
