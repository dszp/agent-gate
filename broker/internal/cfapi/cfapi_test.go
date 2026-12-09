package cfapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfapi/cffake"
)

const acct = "0123456789abcdef0123456789abcdef"

func minterFor(s *cffake.Server, kind cfapi.Kind, groups ...string) cfapi.Minter {
	tok := s.AddMinter(kind, acct, groups...)
	m := cfapi.Minter{Name: "main", Kind: kind, Token: []byte(tok)}
	if kind == cfapi.KindAccount {
		m.AccountID = acct
	}
	return m
}

func groupID(t *testing.T, c cfapi.Client, m cfapi.Minter, name string) string {
	t.Helper()
	gs, err := c.PermissionGroups(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gs {
		if g.Name == name {
			return g.ID
		}
	}
	t.Fatalf("no group %q", name)
	return ""
}

func spec(id string) cfapi.TokenSpec {
	return cfapi.TokenSpec{
		Name:      "opgate host-a change r1",
		ExpiresOn: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
		Policies: []cfapi.Policy{{
			Effect:           "allow",
			PermissionGroups: []cfapi.GroupRef{{ID: id}},
			Resources:        map[string]any{"com.cloudflare.api.account." + acct: "*"},
		}},
	}
}

func TestPathsByKind(t *testing.T) {
	s := cffake.New(t)
	c := cfapi.NewHTTP(s.URL(), nil)
	ctx := context.Background()
	for _, tc := range []struct {
		kind   cfapi.Kind
		prefix string
	}{
		{cfapi.KindAccount, "/accounts/" + acct + "/tokens"},
		{cfapi.KindUser, "/user/tokens"},
	} {
		m := minterFor(s, tc.kind, cfapi.GroupDNSWrite)
		if _, err := c.Verify(ctx, m); err != nil {
			t.Fatalf("%s verify: %v", tc.kind, err)
		}
		id := groupID(t, c, m, cfapi.GroupDNSWrite)
		tok, err := c.Create(ctx, m, spec(id))
		if err != nil {
			t.Fatalf("%s create: %v", tc.kind, err)
		}
		if _, err := c.Get(ctx, m, tok.ID); err != nil {
			t.Fatal(err)
		}
		if err := c.Update(ctx, m, tok.ID, spec(id)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.List(ctx, m); err != nil {
			t.Fatal(err)
		}
		if err := c.Delete(ctx, m, tok.ID); err != nil {
			t.Fatal(err)
		}
		for _, call := range []struct{ method, path string }{
			{"GET", tc.prefix + "/verify"},
			{"GET", tc.prefix + "/permission_groups"},
			{"POST", tc.prefix},
			{"GET", tc.prefix + "/" + tok.ID},
			{"PUT", tc.prefix + "/" + tok.ID},
			{"DELETE", tc.prefix + "/" + tok.ID},
		} {
			if s.Calls(call.method, call.path) == 0 {
				t.Errorf("%s minter: no %s %s", tc.kind, call.method, call.path)
			}
		}
	}
	if n := s.Calls("GET", "/user/tokens/verify"); n != 1 {
		t.Errorf("user verify calls = %d, want 1", n)
	}
	if n := s.Calls("GET", "/accounts/"+acct+"/tokens/verify"); n != 1 {
		t.Errorf("account verify calls = %d, want 1", n)
	}
}

func TestCreateBody(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		fmt.Fprint(w, `{"success":true,"errors":[],"result":{"id":"t1","value":"v1","status":"active"}}`)
	}))
	defer srv.Close()
	c := cfapi.NewHTTP(srv.URL, nil)
	m := cfapi.Minter{Kind: cfapi.KindAccount, AccountID: acct, Token: []byte("minter-secret")}

	local := time.FixedZone("x", 5*3600)
	sp := spec("g1")
	sp.ExpiresOn = time.Date(2030, 1, 2, 8, 4, 5, 0, local)
	sp.IPIn = []string{"192.0.2.0/24", "198.51.100.7/32"}
	if _, err := c.Create(context.Background(), m, sp); err != nil {
		t.Fatal(err)
	}
	b := bodies[0]
	if b["name"] != sp.Name {
		t.Errorf("name = %v", b["name"])
	}
	pol := b["policies"].([]any)[0].(map[string]any)
	if pol["effect"] != "allow" {
		t.Errorf("effect = %v", pol["effect"])
	}
	if b["expires_on"] != "2030-01-02T03:04:05Z" {
		t.Errorf("expires_on = %v, want UTC RFC 3339", b["expires_on"])
	}
	cond := b["condition"].(map[string]any)["request.ip"].(map[string]any)
	in := cond["in"].([]any)
	if len(in) != 2 || in[0] != "192.0.2.0/24" || in[1] != "198.51.100.7/32" {
		t.Errorf("condition in = %v", in)
	}

	sp.IPIn = nil
	if _, err := c.Create(context.Background(), m, sp); err != nil {
		t.Fatal(err)
	}
	if _, has := bodies[1]["condition"]; has {
		t.Errorf("condition present with no IPIn: %v", bodies[1]["condition"])
	}
}

func TestUpdateSendsFullSpec(t *testing.T) {
	var method string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		_ = json.NewDecoder(r.Body).Decode(&body)
		fmt.Fprint(w, `{"success":true,"errors":[],"result":{"id":"t1"}}`)
	}))
	defer srv.Close()
	c := cfapi.NewHTTP(srv.URL, nil)
	m := cfapi.Minter{Kind: cfapi.KindUser, Token: []byte("minter-secret")}
	if err := c.Update(context.Background(), m, "t1", spec("g1")); err != nil {
		t.Fatal(err)
	}
	if method != "PUT" {
		t.Errorf("method = %s", method)
	}
	for _, k := range []string{"name", "policies", "expires_on"} {
		if _, ok := body[k]; !ok {
			t.Errorf("PUT body lacks %q: %v", k, body)
		}
	}
}

func TestDelete404IsNil(t *testing.T) {
	s := cffake.New(t)
	c := cfapi.NewHTTP(s.URL(), nil)
	m := minterFor(s, cfapi.KindAccount)
	if err := c.Delete(context.Background(), m, "no-such-token"); err != nil {
		t.Fatalf("404 delete = %v, want nil", err)
	}
	m = minterFor(s, cfapi.KindAccount, cfapi.GroupDNSWrite)
	tok, err := c.Create(context.Background(), m, spec(groupID(t, c, m, cfapi.GroupDNSWrite)))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := c.Delete(context.Background(), m, tok.ID); err != nil {
			t.Fatalf("delete #%d = %v, want nil", i+1, err)
		}
	}
}

func TestListPages(t *testing.T) {
	s := cffake.New(t)
	c := cfapi.NewHTTP(s.URL(), nil)
	m := minterFor(s, cfapi.KindAccount, cfapi.GroupDNSWrite)
	id := groupID(t, c, m, cfapi.GroupDNSWrite)
	for i := 0; i < 120; i++ {
		sp := spec(id)
		sp.Name = fmt.Sprintf("t%03d", i)
		if _, err := c.Create(context.Background(), m, sp); err != nil {
			t.Fatal(err)
		}
	}
	got, err := c.List(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 120 {
		t.Fatalf("listed %d tokens, want 120", len(got))
	}
	if n := s.Calls("GET", "/accounts/"+acct+"/tokens?"); n != 3 {
		t.Errorf("list pages fetched = %d, want 3", n)
	}
	seen := map[string]bool{}
	for _, tk := range got {
		if seen[tk.ID] {
			t.Fatalf("duplicate token %s", tk.ID)
		}
		seen[tk.ID] = true
	}
}

func TestErrorsCarryNoToken(t *testing.T) {
	s := cffake.New(t)
	c := cfapi.NewHTTP(s.URL(), nil)
	ctx := context.Background()
	m := minterFor(s, cfapi.KindAccount, cfapi.GroupDNSWrite)
	id := groupID(t, c, m, cfapi.GroupDNSWrite)
	created, err := c.Create(ctx, m, spec(id))
	if err != nil {
		t.Fatal(err)
	}

	bad := cfapi.Minter{Kind: cfapi.KindAccount, AccountID: acct, Token: []byte("not-a-real-minter-value")}
	_, err = c.Verify(ctx, bad)
	if err == nil {
		t.Fatal("bad minter verified")
	}
	check := func(label string, err error) {
		t.Helper()
		for _, secret := range []string{string(m.Token), string(bad.Token), created.Value} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error carries a token value: %q", label, err)
			}
		}
	}
	check("401", err)
	if cfapi.IPRefused(err) {
		t.Error("a 401 is classed as an IP refusal")
	}
	var ae *cfapi.APIError
	if !asAPI(err, &ae) || ae.Status != 401 {
		t.Fatalf("want 401 APIError, got %v", err)
	}
	if cfapi.Retryable(err) {
		t.Error("401 is retryable")
	}

	s.FailNext(1, 502)
	_, err = c.Verify(ctx, m)
	check("502", err)
	if !cfapi.Retryable(err) {
		t.Errorf("502 not retryable: %v", err)
	}
	s.SetIPFilter(string(m.Token), "203.0.113.0/24")
	_, err = c.Verify(ctx, m)
	check("403", err)
	if cfapi.Retryable(err) {
		t.Error("403 is retryable")
	}
	if !cfapi.IPRefused(err) {
		t.Errorf("IP refusal not recognised: %v", err)
	}
	if cfapi.IPRefused(fmt.Errorf("plain")) {
		t.Error("IPRefused on a non-API error")
	}
}

func asAPI(err error, target **cfapi.APIError) bool {
	ae, ok := err.(*cfapi.APIError)
	if ok {
		*target = ae
	}
	return ok
}

func TestErrorScrubsEchoedToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"bad token minter-secret-xyz"}],"result":null}`)
	}))
	defer srv.Close()
	c := cfapi.NewHTTP(srv.URL, nil)
	m := cfapi.Minter{Kind: cfapi.KindUser, Token: []byte("minter-secret-xyz")}
	_, err := c.Verify(context.Background(), m)
	if err == nil || strings.Contains(err.Error(), "minter-secret-xyz") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "bad token") {
		t.Errorf("Cloudflare's message dropped: %v", err)
	}
}

func TestReadConditionEitherKey(t *testing.T) {
	for _, key := range []string{"request.ip", "request_ip"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"success":true,"errors":[],"result":{"id":"t1","name":"n","status":"active","expires_on":"2030-01-02T03:04:05Z","condition":{%q:{"in":["192.0.2.1/32"]}}}}`, key)
		}))
		c := cfapi.NewHTTP(srv.URL, nil)
		tok, err := c.Get(context.Background(), cfapi.Minter{Kind: cfapi.KindUser, Token: []byte("m")}, "t1")
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if len(tok.IPIn) != 1 || tok.IPIn[0] != "192.0.2.1/32" {
			t.Errorf("%s: IPIn = %v", key, tok.IPIn)
		}
		if !tok.ExpiresOn.Equal(time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)) {
			t.Errorf("%s: expires = %v", key, tok.ExpiresOn)
		}
	}
}

func TestZoneID(t *testing.T) {
	s := cffake.New(t)
	c := cfapi.NewHTTP(s.URL(), nil)
	m := minterFor(s, cfapi.KindAccount, cfapi.GroupZoneRead)
	want := s.AddZone(acct, "example.test")
	s.AddZone("0000000000000000000000000000ffff", "other.test")

	got, err := c.ZoneID(context.Background(), m, acct, "example.test")
	if err != nil || got != want {
		t.Fatalf("ZoneID = %q, %v; want %q", got, err, want)
	}
	_, err = c.ZoneID(context.Background(), m, acct, "other.test")
	if err == nil {
		t.Fatal("zone from another account resolved")
	}
	_, err = c.ZoneID(context.Background(), m, acct, "missing.test")
	var ae *cfapi.APIError
	if !asAPI(err, &ae) || !strings.Contains(ae.Message, "missing.test") {
		t.Fatalf("err = %v, want APIError naming the zone", err)
	}
}

func TestBodyBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"success":true,"result":"`+strings.Repeat("a", 2<<20)+`"}`)
	}))
	defer srv.Close()
	c := cfapi.NewHTTP(srv.URL, nil)
	if _, err := c.Verify(context.Background(), cfapi.Minter{Kind: cfapi.KindUser, Token: []byte("m")}); err == nil {
		t.Fatal("oversize body accepted")
	}
}

func TestTransportErrorRetryable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	c := cfapi.NewHTTP(url, nil)
	_, err := c.Verify(context.Background(), cfapi.Minter{Kind: cfapi.KindUser, Token: []byte("m")})
	if err == nil || !cfapi.Retryable(err) {
		t.Fatalf("connection refused: err=%v retryable=%v", err, err != nil && cfapi.Retryable(err))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Verify(ctx, cfapi.Minter{Kind: cfapi.KindUser, Token: []byte("m")}); cfapi.Retryable(err) {
		t.Errorf("cancelled context is retryable: %v", err)
	}
}

func TestBadIDsNeverReachServer(t *testing.T) {
	s := cffake.New(t)
	c := cfapi.NewHTTP(s.URL(), nil)
	m := minterFor(s, cfapi.KindAccount, cfapi.GroupDNSWrite)
	ctx := context.Background()
	for _, id := range []string{"", ".", "..", "a/b", "a b", "a?x=1", strings.Repeat("a", 65)} {
		if _, err := c.Get(ctx, m, id); err == nil {
			t.Errorf("Get(%q) accepted", id)
		}
		if err := c.Update(ctx, m, id, spec("g")); err == nil {
			t.Errorf("Update(%q) accepted", id)
		}
		if err := c.Delete(ctx, m, id); err == nil {
			t.Errorf("Delete(%q) accepted", id)
		}
	}
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		if n := s.Calls(method, ""); n != 0 {
			t.Errorf("%d %s requests reached the server", n, method)
		}
	}
	bad := m
	bad.AccountID = ".."
	if _, err := c.Verify(ctx, bad); err == nil || s.Calls("GET", "") != 0 {
		t.Errorf("bad account id: err=%v calls=%d", err, s.Calls("GET", ""))
	}
}

func TestMinterNeverPrintsToken(t *testing.T) {
	const tok = "cfm-super-secret-value"
	m := cfapi.Minter{Name: "main", Kind: cfapi.KindAccount, AccountID: "acct", Token: []byte(tok)}
	for _, v := range []any{m, &m} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
			out := fmt.Sprintf(verb, v)
			if strings.Contains(out, tok) || strings.Contains(out, fmt.Sprintf("%x", tok)) {
				t.Fatalf("%s leaked the token: %s", verb, out)
			}
			if !strings.Contains(out, "[redacted]") {
				t.Fatalf("%s does not show the redaction: %s", verb, out)
			}
		}
	}
	if b, err := json.Marshal(m); err != nil || strings.Contains(string(b), "Token") || strings.Contains(string(b), tok) {
		t.Fatalf("json leaked: %s %v", b, err)
	}
}

// Cloudflare answers code 9109 both for a caller outside the token's IP
// condition and for a bad or revoked token. Only the message tells them apart.
func TestIPRefusedNeedsLocationMessage(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		msg    string
		want   bool
	}{
		"location refusal":             {403, "Cannot use the access token from location: 192.0.2.10", true},
		"location refusal, any case":   {403, "CANNOT USE THE ACCESS TOKEN FROM LOCATION: 192.0.2.10", true},
		"location refusal, 401":        {401, "Cannot use the access token from location: 192.0.2.10", true},
		"invalid token, 401":           {401, "Invalid access token", false},
		"invalid token, 403":           {403, "Invalid access token", false},
		"location message, wrong code": {403, "", false},
	} {
		ae := &cfapi.APIError{Status: tc.status, Codes: []int{9109}, Message: tc.msg}
		if name == "location message, wrong code" {
			ae = &cfapi.APIError{Status: 403, Codes: []int{7003}, Message: "Cannot use the access token from location: 192.0.2.10"}
		}
		if got := cfapi.IPRefused(ae); got != tc.want {
			t.Errorf("%s: IPRefused = %v, want %v", name, got, tc.want)
		}
	}
}

// A revoked minter must not read as an IP refusal, or the owner is told to
// edit a filter that is not the problem.
func TestRevokedMinterIsNotIPRefused(t *testing.T) {
	s := cffake.New(t)
	c := cfapi.NewHTTP(s.URL(), nil)
	gone := cfapi.Minter{Kind: cfapi.KindAccount, AccountID: acct, Token: []byte("revoked-minter-value")}
	_, err := c.Verify(context.Background(), gone)
	var ae *cfapi.APIError
	if !asAPI(err, &ae) || ae.Status != 401 || len(ae.Codes) != 1 || ae.Codes[0] != 9109 || ae.Message != "Invalid access token" {
		t.Fatalf("want 401 code 9109 Invalid access token, got %v", err)
	}
	if cfapi.IPRefused(err) {
		t.Error("an invalid token is classed as an IP refusal")
	}
}
