// Package ghapi is the only code that talks to the GitHub API. It reads an
// app installation, creates installation access tokens with the app key the
// caller supplies, and revokes them. It never stores or logs the key or a
// token.
package ghapi

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const DefaultBaseURL = "https://api.github.com"

const (
	apiVersion = "2022-11-28"
	// A token response lists every repository as a full object, about 6 KiB
	// each, for up to 500 of them.
	maxBody        = 16 << 20
	defaultTimeout = 15 * time.Second
	maxMessage     = 500
)

// Minter is one installation of one app.
type Minter struct {
	ClientID       string
	InstallationID int64
	Key            *rsa.PrivateKey `json:"-"` // owned by the caller; ghapi never retains it
}

// minterView is Minter with the key masked. It has no methods, so printing
// it cannot recurse into Minter's Format.
type minterView struct {
	ClientID       string
	InstallationID int64
	Key            string
}

func (m Minter) view() minterView {
	return minterView{ClientID: m.ClientID, InstallationID: m.InstallationID, Key: "[redacted]"}
}

// Format prints the minter with its key masked under every verb and flag
// (%v, %+v, %#v, %s, %x ...), so logging a Minter cannot leak the key.
func (m Minter) Format(f fmt.State, _ rune) {
	switch {
	case f.Flag('#'):
		_, _ = fmt.Fprint(f, m.GoString())
	case f.Flag('+'):
		_, _ = fmt.Fprintf(f, "%+v", m.view())
	default:
		_, _ = fmt.Fprintf(f, "%v", m.view())
	}
}

// GoString is the %#v form, with the key masked.
func (m Minter) GoString() string {
	return fmt.Sprintf("ghapi.Minter{ClientID:%q, InstallationID:%d, Key:\"[redacted]\"}", m.ClientID, m.InstallationID)
}

// Installation is what GitHub says an installation was granted.
type Installation struct {
	ID                   int64
	Account, AccountType string
	Permissions          map[string]string
	RepositorySelection  string // "all" or "selected"
	Suspended            bool
}

// TokenSpec narrows a token below its installation. Both fields are required.
type TokenSpec struct {
	Repositories []string          `json:"repositories"` // names, without the owner
	Permissions  map[string]string `json:"permissions"`
}

// Token is a created installation access token.
type Token struct {
	Value        string
	ExpiresAt    time.Time
	Permissions  map[string]string
	Repositories []string
}

type Client interface {
	Installation(ctx context.Context, m Minter) (Installation, error)
	CreateToken(ctx context.Context, m Minter, spec TokenSpec) (Token, error)
	Revoke(ctx context.Context, token string) error
}

// HTTP implements Client against the GitHub REST API.
type HTTP struct {
	// Now is the clock app JWTs are stamped with; nil means time.Now.
	Now func() time.Time

	base string
	hc   *http.Client
}

var _ Client = (*HTTP)(nil)

// NewHTTP returns a client for baseURL. A nil hc gets a 15-second timeout.
func NewHTTP(baseURL string, hc *http.Client) *HTTP {
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	return &HTTP{base: strings.TrimRight(baseURL, "/"), hc: hc}
}

// do sends one request authenticated by bearer and decodes a 2xx answer into
// out, unless out is nil. For a 2xx answer it also returns whatever of the body
// arrived, even with an error, so CreateToken can revoke a token it can't use.
func (c *HTTP) do(ctx context.Context, bearer, method, path string, body, out any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("ghapi: encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, fmt.Errorf("ghapi: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// *url.Error carries the URL and a wrapped cause; the bearer is a header, not in either.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, &transportError{err: err}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	// The status stands whatever happened to the body.
	if resp.StatusCode/100 != 2 {
		if err != nil || len(raw) > maxBody {
			raw = nil
		}
		return nil, apiError(resp.StatusCode, raw, bearer)
	}
	if err != nil {
		return raw, &transportError{err: err}
	}
	if len(raw) > maxBody {
		return raw, fmt.Errorf("ghapi: response over %d bytes", maxBody)
	}
	if out == nil {
		return raw, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return raw, fmt.Errorf("ghapi: decode response (HTTP %d): %w", resp.StatusCode, err)
	}
	return raw, nil
}

func apiError(status int, raw []byte, bearer string) *APIError {
	var w struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &w) // a non-JSON error body falls back to the status text
	msg := w.Message
	if msg == "" {
		msg = http.StatusText(status)
	}
	if bearer != "" {
		msg = strings.ReplaceAll(msg, bearer, "[redacted]")
	}
	if len(msg) > maxMessage {
		msg = msg[:maxMessage] + "..."
	}
	return &APIError{Status: status, Message: msg}
}

// asApp calls an app endpoint of m's installation with a fresh JWT.
func (c *HTTP) asApp(ctx context.Context, m Minter, method, suffix string, body, out any) ([]byte, error) {
	if m.InstallationID <= 0 {
		return nil, errors.New("ghapi: minter has no installation ID")
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	jwt, err := SignJWT(m.Key, m.ClientID, now())
	if err != nil {
		return nil, err
	}
	return c.do(ctx, jwt, method, "/app/installations/"+strconv.FormatInt(m.InstallationID, 10)+suffix, body, out)
}

func (c *HTTP) Installation(ctx context.Context, m Minter) (Installation, error) {
	var w struct {
		ID      int64 `json:"id"`
		Account struct {
			Login string `json:"login"`
			Type  string `json:"type"`
		} `json:"account"`
		Permissions         map[string]string `json:"permissions"`
		RepositorySelection string            `json:"repository_selection"`
		SuspendedAt         *string           `json:"suspended_at"`
	}
	if _, err := c.asApp(ctx, m, http.MethodGet, "", nil, &w); err != nil {
		return Installation{}, err
	}
	if w.ID != m.InstallationID {
		return Installation{}, errors.New("ghapi: GitHub answered for a different installation")
	}
	return Installation{
		ID: w.ID, Account: w.Account.Login, AccountType: w.Account.Type,
		Permissions: w.Permissions, RepositorySelection: w.RepositorySelection,
		Suspended: w.SuspendedAt != nil,
	}, nil
}

// CreateToken refuses an empty list: GitHub reads an omitted one as
// everything the installation has. If GitHub answers 2xx but the token can't
// be returned, it tries to revoke it.
func (c *HTTP) CreateToken(ctx context.Context, m Minter, spec TokenSpec) (Token, error) {
	if len(spec.Repositories) == 0 || len(spec.Permissions) == 0 {
		return Token{}, errors.New("ghapi: a token needs at least one repository and one permission")
	}
	var w struct {
		Token        string            `json:"token"`
		ExpiresAt    time.Time         `json:"expires_at"`
		Permissions  map[string]string `json:"permissions"`
		Repositories []struct {
			Name string `json:"name"`
		} `json:"repositories"`
	}
	raw, err := c.asApp(ctx, m, http.MethodPost, "/access_tokens", spec, &w)
	if err == nil && (w.Token == "" || w.ExpiresAt.IsZero()) {
		err = errors.New("ghapi: create response had no token or expiry")
	}
	if err != nil {
		return Token{}, c.discard(ctx, raw, err)
	}
	t := Token{Value: w.Token, ExpiresAt: w.ExpiresAt, Permissions: w.Permissions}
	for _, r := range w.Repositories {
		t.Repositories = append(t.Repositories, r.Name)
	}
	return t, nil
}

// tokenField finds the token in a body too broken to decode. GitHub sends it
// first, and the closing quote shows it arrived whole.
var tokenField = regexp.MustCompile(`"token"\s*:\s*"([A-Za-z0-9_.-]+)"`)

// discard revokes the token in raw, if there is one, and returns cause.
func (c *HTTP) discard(ctx context.Context, raw []byte, cause error) error {
	found := tokenField.FindSubmatch(raw)
	if found == nil {
		return cause
	}
	// The caller's context may be what broke the read.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTimeout)
	defer cancel()
	if err := c.Revoke(ctx, string(found[1])); err != nil {
		return fmt.Errorf("%w (the issued token was not revoked and expires within the hour: %v)", cause, err)
	}
	return cause
}

// Revoke ends token. GitHub has no revoke-by-ID: the token authenticates its
// own deletion.
func (c *HTTP) Revoke(ctx context.Context, token string) error {
	if token == "" {
		return errors.New("ghapi: no token to revoke")
	}
	_, err := c.do(ctx, token, http.MethodDelete, "/installation/token", nil, nil)
	return err
}
