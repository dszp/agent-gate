package cfapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
)

func traceServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestEgressParse(t *testing.T) {
	good := "fl=1f1\nh=www.example.test\nip=203.0.113.9\nts=1.5\nvisit_scheme=https\n"
	cases := []struct {
		name   string
		status int
		body   string
		want   string // address, or "" for an error
		errIn  string
	}{
		{"good body", 200, good, "203.0.113.9", ""},
		{"CRLF lines", 200, "h=x\r\nip=2001:db8::5\r\n", "2001:db8::5", ""},
		{"no ip line", 200, "fl=1f1\nh=www.example.test\n", "", "no ip= line"},
		{"ip is not an address", 200, "ip=not-an-address\n", "", "not an address"},
		{"5 KiB body", 200, "ip=203.0.113.9\n" + strings.Repeat("x=y\n", 1300), "", "larger than 4 KiB"},
		{"non-200", 503, good, "", "503"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := traceServer(t, c.status, c.body)
			got, err := cfapi.Egress(context.Background(), srv.Client(), srv.URL)
			if c.want == "" {
				if err == nil || !strings.Contains(err.Error(), c.errIn) {
					t.Fatalf("got %v, %v; want an error containing %q", got, err, c.errIn)
				}
				return
			}
			if err != nil || got.String() != c.want {
				t.Fatalf("got %v, %v; want %s", got, err, c.want)
			}
		})
	}
}

func TestEgressUnreachable(t *testing.T) {
	srv := traceServer(t, 200, "ip=203.0.113.9\n")
	srv.Close()
	if _, err := cfapi.Egress(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("an unreachable endpoint gave an address")
	}
}

func TestTraceURL(t *testing.T) {
	if cfapi.TraceURL != "https://www.cloudflare.com/cdn-cgi/trace" {
		t.Fatal(cfapi.TraceURL)
	}
}
