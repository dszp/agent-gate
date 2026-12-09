// Package cfapi is the only code that talks to the Cloudflare API. It mints,
// reads, updates and deletes API tokens on behalf of a minter token the
// caller supplies. It never stores, logs or returns the minter token.
package cfapi

import (
	"bytes"
	"context"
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

const DefaultBaseURL = "https://api.cloudflare.com/client/v4"

const (
	maxBody        = 1 << 20
	defaultTimeout = 15 * time.Second
	listPerPage    = 50
	maxListPages   = 200
	maxMessage     = 500
)

type Kind string

const (
	KindAccount Kind = "account"
	KindUser    Kind = "user"
)

// Permission group names the later tasks refer to. The Workers names are what
// the Cloudflare docs state; cfscope, the scope draft and the fake all read
// these constants so a probe result changes one line.
const (
	GroupWorkersEditor       = "Workers Editor"        // owner probe 1
	GroupWorkersRoutesWrite  = "Workers Routes Write"  // owner probe 1
	GroupWorkersAdmin        = "Workers Admin"         // owner probe 1
	GroupWorkersScriptsWrite = "Workers Scripts Write" // account-level; the form `cf draft` emits
	GroupZoneRead            = "Zone Read"
	GroupDNSWrite            = "DNS Write"
	GroupAccessAppsWrite     = "Access: Apps and Policies Write"
)

// BuiltinDenyNames are the groups opgate never lets a minted token hold.
// cfscope.Builtin wraps this list and adds IDs once the owner probe fills them.
var BuiltinDenyNames = []string{
	"API Tokens Write",
	"API Tokens Read",
	"Account API Tokens Write",
	"Account API Tokens Read",
	"Memberships Write",
	"Account Settings Write",
	"Billing Write",
	"Billing Read",
	"User Details Write",
}

// ScopeUser is the resource scope of a user-level permission group.
const ScopeUser = "com.cloudflare.api.user"

// builtinUserLevel are the built-ins that are user-level permission groups.
// An account minter's permission_groups listing (under /accounts/{id}) is
// expected not to offer them. That Cloudflare cannot put a group the
// listing does not offer on a token the minter creates is an assumption,
// pending the owner probe; so is this list.
var builtinUserLevel = map[string]bool{
	"API Tokens Write":   true,
	"API Tokens Read":    true,
	"Memberships Write":  true,
	"User Details Write": true,
}

// BuiltinUserLevel reports whether the built-in deny entry name is a
// user-level group, absent from an account minter's listing.
func BuiltinUserLevel(name string) bool { return builtinUserLevel[name] }

// WorkerResource is the policy resource that names one Worker script: an
// account key mapping to a nested object. Cloudflare rejected this form in
// the first live mint (400 "Token creation request was rejected"), so
// cfscope refuses the workers key and nothing calls this. The form a
// dashboard-built token uses is {"com.cloudflare.api.account.<acct>":
// {"com.cloudflare.edge.worker.script.<script id>": "*"}}, with the Worker's
// 32-hex ID rather than its name, and four permission groups the account
// minters cannot grant yet; re-enabling per-Worker scopes starts there.
func WorkerResource(accountID, worker string) (key string, nested map[string]any) {
	return "com.cloudflare.api.account." + accountID,
		map[string]any{"com.cloudflare.api.account.worker.script." + worker: "*"}
}

type Minter struct {
	Name      string
	Kind      Kind
	AccountID string
	Token     []byte `json:"-"` // owned by the caller; cfapi never retains or clears it
}

// minterView is Minter with the token masked. It has no methods, so printing
// it cannot recurse into Minter's Format.
type minterView struct {
	Name      string
	Kind      Kind
	AccountID string
	Token     string
}

func (m Minter) view() minterView {
	return minterView{Name: m.Name, Kind: m.Kind, AccountID: m.AccountID, Token: "[redacted]"}
}

// Format prints the minter with its token masked under every verb and flag
// (%v, %+v, %#v, %s, %x ...), so logging a Minter cannot leak the token.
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

// GoString is the %#v form, with the token masked.
func (m Minter) GoString() string {
	return fmt.Sprintf("cfapi.Minter{Name:%q, Kind:%q, AccountID:%q, Token:\"[redacted]\"}", m.Name, string(m.Kind), m.AccountID)
}

type PermissionGroup struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
}

type GroupRef struct {
	ID string `json:"id"`
}

type Policy struct {
	Effect           string         `json:"effect"`
	PermissionGroups []GroupRef     `json:"permission_groups"`
	Resources        map[string]any `json:"resources"`
}

type TokenSpec struct {
	Name      string
	Policies  []Policy
	ExpiresOn time.Time
	IPIn      []string
}

type Token struct {
	ID, Name, Status string
	ExpiresOn        time.Time
	Policies         []Policy
	IPIn             []string
	Value            string // only on the Create response
}

type Verified struct {
	ID, Status string
	ExpiresOn  time.Time
}

type Client interface {
	Verify(ctx context.Context, m Minter) (Verified, error)
	PermissionGroups(ctx context.Context, m Minter) ([]PermissionGroup, error)
	Create(ctx context.Context, m Minter, spec TokenSpec) (Token, error)
	Get(ctx context.Context, m Minter, id string) (Token, error)
	Update(ctx context.Context, m Minter, id string, spec TokenSpec) error
	Delete(ctx context.Context, m Minter, id string) error // a 404 counts as deleted
	List(ctx context.Context, m Minter) ([]Token, error)
	ZoneID(ctx context.Context, m Minter, accountID, zone string) (string, error)
}

// HTTP implements Client against the Cloudflare REST API.
type HTTP struct {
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

type envelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		Page       int `json:"page"`
		PerPage    int `json:"per_page"`
		TotalPages int `json:"total_pages"`
		Count      int `json:"count"`
	} `json:"result_info"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// idPath returns "/"+id for a token id, or an error before any request is
// made when id could address a different path ("", ".", "..", "a/b").
func idPath(id string) (string, error) {
	if !idPattern.MatchString(id) {
		return "", errors.New("cfapi: invalid token id")
	}
	return "/" + id, nil
}

// tokenBase is the token collection path for the minter's kind.
func tokenBase(m Minter) (string, error) {
	switch m.Kind {
	case KindAccount:
		if !idPattern.MatchString(m.AccountID) {
			return "", errors.New("cfapi: account minter has a missing or invalid account id")
		}
		return "/accounts/" + m.AccountID + "/tokens", nil
	case KindUser:
		return "/user/tokens", nil
	}
	return "", fmt.Errorf("cfapi: unknown minter kind %q", m.Kind)
}

func (c *HTTP) do(ctx context.Context, m Minter, method, path string, q url.Values, body any) (*envelope, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("cfapi: encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, fmt.Errorf("cfapi: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+string(m.Token))
	req.Header.Set("Accept", "application/json")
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
	if err != nil {
		return nil, &transportError{err: err}
	}
	if len(raw) > maxBody {
		return nil, fmt.Errorf("cfapi: response over %d bytes", maxBody)
	}
	var env envelope
	parseErr := json.Unmarshal(raw, &env)
	if resp.StatusCode/100 != 2 || (parseErr == nil && !env.Success) {
		ae := &APIError{Status: resp.StatusCode}
		var msgs []string
		for _, e := range env.Errors {
			ae.Codes = append(ae.Codes, e.Code)
			msgs = append(msgs, e.Message)
		}
		msg := strings.Join(msgs, "; ")
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		if len(m.Token) > 0 {
			msg = strings.ReplaceAll(msg, string(m.Token), "[redacted]")
		}
		if len(msg) > maxMessage {
			msg = msg[:maxMessage] + "..."
		}
		ae.Message = msg
		if ae.Status/100 == 2 {
			ae.Status = http.StatusBadGateway // 2xx with success=false still failed
		}
		return nil, ae
	}
	if parseErr != nil {
		return nil, fmt.Errorf("cfapi: decode response (HTTP %d): %w", resp.StatusCode, parseErr)
	}
	return &env, nil
}

type wireCondition struct {
	RequestIP    *wireIPSet `json:"request.ip,omitempty"`
	RequestIPAlt *wireIPSet `json:"request_ip,omitempty"`
}

type wireIPSet struct {
	In    []string `json:"in,omitempty"`
	NotIn []string `json:"not_in,omitempty"`
}

type wireToken struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Status    string         `json:"status"`
	ExpiresOn string         `json:"expires_on"`
	Policies  []Policy       `json:"policies"`
	Condition *wireCondition `json:"condition"`
	Value     string         `json:"value"`
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, s)
}

func (w wireToken) token() (Token, error) {
	exp, err := parseTime(w.ExpiresOn)
	if err != nil {
		return Token{}, fmt.Errorf("cfapi: expires_on: %w", err)
	}
	t := Token{ID: w.ID, Name: w.Name, Status: w.Status, ExpiresOn: exp, Policies: w.Policies, Value: w.Value}
	if c := w.Condition; c != nil {
		switch {
		case c.RequestIP != nil:
			t.IPIn = c.RequestIP.In
		case c.RequestIPAlt != nil:
			t.IPIn = c.RequestIPAlt.In
		}
	}
	return t, nil
}

func specBody(spec TokenSpec) map[string]any {
	body := map[string]any{"name": spec.Name, "policies": spec.Policies}
	if !spec.ExpiresOn.IsZero() {
		body["expires_on"] = spec.ExpiresOn.UTC().Format(time.RFC3339)
	}
	if len(spec.IPIn) > 0 {
		body["condition"] = map[string]any{"request.ip": map[string]any{"in": spec.IPIn}}
	}
	return body
}

func (c *HTTP) Verify(ctx context.Context, m Minter) (Verified, error) {
	base, err := tokenBase(m)
	if err != nil {
		return Verified{}, err
	}
	env, err := c.do(ctx, m, http.MethodGet, base+"/verify", nil, nil)
	if err != nil {
		return Verified{}, err
	}
	var w wireToken
	if err := json.Unmarshal(env.Result, &w); err != nil {
		return Verified{}, fmt.Errorf("cfapi: decode verify: %w", err)
	}
	exp, err := parseTime(w.ExpiresOn)
	if err != nil {
		return Verified{}, fmt.Errorf("cfapi: expires_on: %w", err)
	}
	return Verified{ID: w.ID, Status: w.Status, ExpiresOn: exp}, nil
}

func (c *HTTP) PermissionGroups(ctx context.Context, m Minter) ([]PermissionGroup, error) {
	base, err := tokenBase(m)
	if err != nil {
		return nil, err
	}
	env, err := c.do(ctx, m, http.MethodGet, base+"/permission_groups", nil, nil)
	if err != nil {
		return nil, err
	}
	var gs []PermissionGroup
	if err := json.Unmarshal(env.Result, &gs); err != nil {
		return nil, fmt.Errorf("cfapi: decode permission groups: %w", err)
	}
	return gs, nil
}

func (c *HTTP) Create(ctx context.Context, m Minter, spec TokenSpec) (Token, error) {
	base, err := tokenBase(m)
	if err != nil {
		return Token{}, err
	}
	env, err := c.do(ctx, m, http.MethodPost, base, nil, specBody(spec))
	if err != nil {
		return Token{}, err
	}
	var w wireToken
	if err := json.Unmarshal(env.Result, &w); err != nil {
		return Token{}, fmt.Errorf("cfapi: decode created token: %w", err)
	}
	if w.ID == "" || w.Value == "" {
		return Token{}, errors.New("cfapi: create response had no id or value")
	}
	return w.token()
}

func (c *HTTP) Get(ctx context.Context, m Minter, id string) (Token, error) {
	base, err := tokenBase(m)
	if err != nil {
		return Token{}, err
	}
	idp, err := idPath(id)
	if err != nil {
		return Token{}, err
	}
	env, err := c.do(ctx, m, http.MethodGet, base+idp, nil, nil)
	if err != nil {
		return Token{}, err
	}
	var w wireToken
	if err := json.Unmarshal(env.Result, &w); err != nil {
		return Token{}, fmt.Errorf("cfapi: decode token: %w", err)
	}
	return w.token()
}

// Update sends the whole spec: Cloudflare's docs don't say whether omitted
// fields on PUT keep their values.
func (c *HTTP) Update(ctx context.Context, m Minter, id string, spec TokenSpec) error {
	base, err := tokenBase(m)
	if err != nil {
		return err
	}
	idp, err := idPath(id)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, m, http.MethodPut, base+idp, nil, specBody(spec))
	return err
}

func (c *HTTP) Delete(ctx context.Context, m Minter, id string) error {
	base, err := tokenBase(m)
	if err != nil {
		return err
	}
	idp, err := idPath(id)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, m, http.MethodDelete, base+idp, nil, nil)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return nil
	}
	return err
}

func (c *HTTP) List(ctx context.Context, m Minter) ([]Token, error) {
	base, err := tokenBase(m)
	if err != nil {
		return nil, err
	}
	var out []Token
	for page := 1; page <= maxListPages; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(listPerPage)}}
		env, err := c.do(ctx, m, http.MethodGet, base, q, nil)
		if err != nil {
			return nil, err
		}
		var ws []wireToken
		if err := json.Unmarshal(env.Result, &ws); err != nil {
			return nil, fmt.Errorf("cfapi: decode token list: %w", err)
		}
		for _, w := range ws {
			t, err := w.token()
			if err != nil {
				return nil, err
			}
			out = append(out, t)
		}
		if len(ws) == 0 || page >= env.ResultInfo.TotalPages {
			return out, nil
		}
	}
	return nil, fmt.Errorf("cfapi: token list over %d pages", maxListPages)
}

func (c *HTTP) ZoneID(ctx context.Context, m Minter, accountID, zone string) (string, error) {
	q := url.Values{"name": {zone}, "account.id": {accountID}}
	env, err := c.do(ctx, m, http.MethodGet, "/zones", q, nil)
	if err != nil {
		return "", err
	}
	var zs []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(env.Result, &zs); err != nil {
		return "", fmt.Errorf("cfapi: decode zones: %w", err)
	}
	for _, z := range zs {
		if strings.EqualFold(z.Name, zone) && z.ID != "" {
			return z.ID, nil
		}
	}
	return "", &APIError{Status: http.StatusNotFound, Message: fmt.Sprintf("zone %q not found in the account", zone)}
}
