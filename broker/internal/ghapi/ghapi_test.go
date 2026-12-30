package ghapi_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/ghapi"
	"github.com/dszp/agent-gate/broker/internal/ghapi/ghfake"
)

const (
	clientID       = "example-client-id"
	installationID = 12345678
)

type sent struct {
	method, path string
	header       http.Header
	body         []byte
}

// recorder keeps a copy of every request the client sends.
type recorder struct {
	reqs      []sent
	respBytes int // size of the last response body
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	s := sent{method: req.Method, path: req.URL.Path, header: req.Header.Clone()}
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		s.body = b
		req.Body = io.NopCloser(bytes.NewReader(b))
	}
	r.reqs = append(r.reqs, s)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	r.respBytes = len(b)
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

type fixture struct {
	fake *ghfake.Server
	c    *ghapi.HTTP
	m    ghapi.Minter
	rec  *recorder
	now  time.Time
}

func setup(t *testing.T, mut ...func(*ghapi.Installation)) fixture {
	t.Helper()
	inst := ghapi.Installation{
		ID: installationID, Account: "example-org", AccountType: "Organization",
		Permissions:         map[string]string{"contents": "write", "issues": "read", "metadata": "read"},
		RepositorySelection: "selected",
	}
	for _, f := range mut {
		f(&inst)
	}
	// A clock far from the real one shows that expiry follows the fake's.
	now := time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)
	fake := ghfake.New(t)
	fake.SetNow(now)
	fake.AddApp(clientID, &testKey().PublicKey, inst, "repo-a", "repo-b")
	rec := &recorder{}
	c := ghapi.NewHTTP(fake.URL(), &http.Client{Transport: rec})
	c.Now = func() time.Time { return now }
	return fixture{fake: fake, c: c, rec: rec, now: now,
		m: ghapi.Minter{ClientID: clientID, InstallationID: installationID, Key: testKey()}}
}

func narrow() ghapi.TokenSpec {
	return ghapi.TokenSpec{Repositories: []string{"repo-a"}, Permissions: map[string]string{"contents": "write"}}
}

func wantStatus(t *testing.T, err error, status int) {
	t.Helper()
	var ae *ghapi.APIError
	if !errors.As(err, &ae) || ae.Status != status {
		t.Errorf("error = %v, want APIError with status %d", err, status)
	}
}

func TestInstallation(t *testing.T) {
	f := setup(t)
	got, err := f.c.Installation(context.Background(), f.m)
	if err != nil {
		t.Fatal(err)
	}
	want := ghapi.Installation{
		ID: installationID, Account: "example-org", AccountType: "Organization",
		Permissions:         map[string]string{"contents": "write", "issues": "read", "metadata": "read"},
		RepositorySelection: "selected",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("installation = %+v, want %+v", got, want)
	}
	// Print only these two: the header map also holds the app JWT.
	h := f.rec.reqs[0].header
	if got := h.Get("Accept"); got != "application/vnd.github+json" {
		t.Errorf("Accept = %q", got)
	}
	if got := h.Get("X-GitHub-Api-Version"); got != "2022-11-28" {
		t.Errorf("X-GitHub-Api-Version = %q", got)
	}
}

func TestSuspendedInstallation(t *testing.T) {
	f := setup(t, func(i *ghapi.Installation) { i.Suspended = true })
	got, err := f.c.Installation(context.Background(), f.m)
	if err != nil || !got.Suspended {
		t.Fatalf("Installation = %+v, %v; want suspended", got, err)
	}
	_, err = f.c.CreateToken(context.Background(), f.m, narrow())
	wantStatus(t, err, 403)
}

func TestCreateTokenNarrows(t *testing.T) {
	f := setup(t)
	tok, err := f.c.CreateToken(context.Background(), f.m, narrow())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok.Value, "ghs_fake_") {
		t.Errorf("value has the wrong shape")
	}
	if !slices.Equal(tok.Repositories, []string{"repo-a"}) {
		t.Errorf("repositories = %v", tok.Repositories)
	}
	if !tok.ExpiresAt.Equal(f.now.Add(time.Hour)) {
		t.Errorf("expires = %v, want %v", tok.ExpiresAt, f.now.Add(time.Hour))
	}
	if tok.Permissions["contents"] != "write" || tok.Permissions["issues"] != "" {
		t.Errorf("permissions = %v", tok.Permissions)
	}
	var body map[string]any
	if err := json.Unmarshal(f.rec.reqs[0].body, &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"repositories": []any{"repo-a"}, "permissions": map[string]any{"contents": "write"}}
	if !reflect.DeepEqual(body, want) {
		t.Errorf("body = %s", f.rec.reqs[0].body)
	}
	if got, want := f.fake.Calls(), []string{"POST /app/installations/12345678/access_tokens"}; !slices.Equal(got, want) {
		t.Errorf("calls = %v", got)
	}
}

func TestCreateTokenBeyondInstallation(t *testing.T) {
	f := setup(t)
	for name, spec := range map[string]ghapi.TokenSpec{
		"permission not granted": {Repositories: []string{"repo-a"}, Permissions: map[string]string{"workflows": "write"}},
		"level above grant":      {Repositories: []string{"repo-a"}, Permissions: map[string]string{"issues": "write"}},
		"repository outside":     {Repositories: []string{"repo-c"}, Permissions: map[string]string{"contents": "read"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.c.CreateToken(context.Background(), f.m, spec)
			wantStatus(t, err, 422)
		})
	}
	if live := f.fake.Live(); len(live) != 0 {
		t.Errorf("%d tokens issued", len(live))
	}
}

// GitHub reads an omitted list as "everything the installation has".
func TestCreateTokenRefusesUnnarrowed(t *testing.T) {
	f := setup(t)
	for name, spec := range map[string]ghapi.TokenSpec{
		"no repositories": {Permissions: map[string]string{"contents": "read"}},
		"no permissions":  {Repositories: []string{"repo-a"}},
	} {
		if _, err := f.c.CreateToken(context.Background(), f.m, spec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(f.rec.reqs) != 0 {
		t.Errorf("%d requests sent", len(f.rec.reqs))
	}
}

func TestAppAuthRefused(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	unknown := f.m
	unknown.ClientID = "other-client-id"
	_, err := f.c.Installation(ctx, unknown)
	wantStatus(t, err, 401)

	other := f.m
	other.InstallationID = 87654321
	_, err = f.c.Installation(ctx, other)
	wantStatus(t, err, 404)

	f.c.Now = func() time.Time { return f.now.Add(-time.Hour) }
	_, err = f.c.Installation(ctx, f.m)
	wantStatus(t, err, 401)
}

func TestRevokeUsesToken(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	a, err := f.c.CreateToken(ctx, f.m, narrow())
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.c.CreateToken(ctx, f.m, narrow())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.c.Revoke(ctx, a.Value); err != nil {
		t.Fatal(err)
	}
	last := f.rec.reqs[len(f.rec.reqs)-1]
	if last.method != "DELETE" || last.path != "/installation/token" {
		t.Errorf("request = %s %s", last.method, last.path)
	}
	if last.header.Get("Authorization") != "Bearer "+a.Value {
		t.Error("revoke did not authenticate with the token")
	}
	if !slices.Equal(f.fake.Live(), []string{b.Value}) {
		t.Errorf("%d tokens live, want only the second", len(f.fake.Live()))
	}
	wantStatus(t, f.c.Revoke(ctx, a.Value), 401)
}

func TestFailNext(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	f.fake.FailNext(502)
	_, err := f.c.CreateToken(ctx, f.m, narrow())
	wantStatus(t, err, 502)
	if _, err := f.c.CreateToken(ctx, f.m, narrow()); err != nil {
		t.Errorf("second call: %v", err)
	}
}

func TestErrorScrubsBearer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "refused: " + r.Header.Get("Authorization")})
	}))
	t.Cleanup(srv.Close)
	err := ghapi.NewHTTP(srv.URL, nil).Revoke(context.Background(), "ghs_fake_secret")
	// Nothing here prints err: if scrubbing broke, it holds the token.
	var ae *ghapi.APIError
	if !errors.As(err, &ae) || ae.Status != 403 {
		t.Fatal("want an APIError with status 403")
	}
	if strings.Contains(err.Error(), "ghs_fake_secret") {
		t.Error("error carries the token")
	}
}

func TestMinterNeverPrintsKey(t *testing.T) {
	m := ghapi.Minter{ClientID: clientID, InstallationID: installationID, Key: testKey()}
	j, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	out := fmt.Sprintf("%v %+v %#v %s %x", m, m, m, m, m) + fmt.Sprintf(" %v %+v %#v ", &m, &m, []ghapi.Minter{m}) + string(j)
	k := testKey()
	der := x509.MarshalPKCS1PrivateKey(k)
	for name, secret := range map[string]string{
		"PEM":              string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})[40:80]),
		"modulus":          k.N.String()[:20],
		"private exponent": k.D.String()[:20],
		"prime":            k.Primes[0].String()[:20],
		"PEM label":        "PRIVATE KEY",
	} {
		if strings.Contains(out, secret) {
			t.Errorf("output contains the %s", name)
		}
	}
	if !strings.Contains(out, "[redacted]") {
		t.Error("redaction failed: no [redacted] marker in the printed minter")
	}
}

func TestCreateTokenAtRepositoryLimit(t *testing.T) {
	f := setup(t, func(i *ghapi.Installation) { i.RepositorySelection = "all" })
	spec := narrow()
	spec.Repositories = nil
	for i := range 500 {
		spec.Repositories = append(spec.Repositories, fmt.Sprintf("%s-%03d", strings.Repeat("r", 96), i))
	}
	tok, err := f.c.CreateToken(context.Background(), f.m, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tok.Repositories, spec.Repositories) {
		t.Errorf("%d repositories back, want 500", len(tok.Repositories))
	}
	// Guards the fake: name-only objects would not test the size limit.
	if n := f.rec.respBytes; n < 2<<20 {
		t.Errorf("response was %d bytes, too small to stand for real repository objects", n)
	}
}

// broken serves status with body, then drops the connection short of the
// declared length when cut is set.
func broken(t *testing.T, status int, body string, cut bool, seen *[]string) *ghapi.HTTP {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			*seen = append(*seen, r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if cut {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)+100))
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return ghapi.NewHTTP(srv.URL, nil)
}

func TestErrorStatusSurvivesBadBody(t *testing.T) {
	m := ghapi.Minter{ClientID: clientID, InstallationID: installationID, Key: testKey()}
	for _, status := range []int{401, 403, 404, 422} {
		for name, c := range map[string]*ghapi.HTTP{
			"oversized":   broken(t, status, `{"message":"`+strings.Repeat("x", 17<<20), false, nil),
			"interrupted": broken(t, status, `{"message":"cut`, true, nil),
		} {
			_, err := c.CreateToken(context.Background(), m, narrow())
			var ae *ghapi.APIError
			if !errors.As(err, &ae) || ae.Status != status || ae.Message != http.StatusText(status) {
				t.Errorf("%d %s: error = %v", status, name, err)
			}
		}
	}
}

// A token GitHub issued but the client can't return would stay live for an
// hour with nobody able to revoke it.
func TestUnusableCreateResponseRevokesToken(t *testing.T) {
	m := ghapi.Minter{ClientID: clientID, InstallationID: installationID, Key: testKey()}
	const head = `{"token":"ghs_fake_orphan","expires_at":"2031-01-01T00:00:00Z"`
	for name, tc := range map[string]struct {
		body string
		cut  bool
	}{
		"oversized":   {head + `,"x":"` + strings.Repeat("x", 17<<20), false},
		"interrupted": {head + `,"repositories":[`, true},
		"malformed":   {head + `,"repositories":7}`, false},
		"no expiry":   {`{"token":"ghs_fake_orphan"}`, false},
	} {
		var seen []string
		tok, err := broken(t, 201, tc.body, tc.cut, &seen).CreateToken(context.Background(), m, narrow())
		if err == nil || tok.Value != "" {
			t.Errorf("%s: want an error and no token", name)
		}
		if !slices.Equal(seen, []string{"Bearer ghs_fake_orphan"}) {
			t.Errorf("%s: %d revocations, want the orphan revoked once", name, len(seen))
		}
	}
}

func TestFakeRequiresBearerScheme(t *testing.T) {
	f := setup(t)
	tok, err := f.c.CreateToken(context.Background(), f.m, narrow())
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodDelete, f.fake.URL()+"/installation/token", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", tok.Value)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 || len(f.fake.Live()) != 1 {
		t.Errorf("status = %d, %d live; want 401 and the token kept", resp.StatusCode, len(f.fake.Live()))
	}
}
