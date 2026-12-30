package daemon

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dszp/agent-gate/broker/internal/approve"
	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/store"
)

const (
	adminTTL       = 10 * time.Minute
	adminMaxBody   = 2 << 20
	adminMaxSecret = 64 << 10
)

type AdminRequest struct {
	Op               string
	Args             []string
	Input            []byte
	Payload          approve.Payload
	RequestID, Token string
	// after, set by handleAdmin and ignored on the wire, lets an operation
	// queue work to run once b.mu is released. The work's output is appended
	// to a successful response; it always runs.
	after *func() string
}

type AdminResponse struct {
	Code        int
	Out, Detail string
}

type adminApproval struct {
	payload approve.Payload
	digest  [32]byte
	expires time.Time
	status  store.AdminStatus
	// An approval of an enrolment that writes sealed data keeps the
	// assertion's PRF output, in memory only, so the enrolment can open
	// the seal in PRF-only mode (enrollmentKey). prfIssue says why it holds
	// none. Both are dropped with the approval (dropAdmin).
	prf        []byte
	prfPasskey string
	prfIssue   string
}

var (
	validID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	hash40  = regexp.MustCompile(`^[a-f0-9]{40}$`)
	hash64  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func adminError(code int, msg string) AdminResponse { return AdminResponse{Code: code, Detail: msg} }

func activatedAdmin() (*net.UnixListener, error) {
	pid := os.Getenv("LISTEN_PID")
	fds := os.Getenv("LISTEN_FDS")
	names := os.Getenv("LISTEN_FDNAMES")
	for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		_ = os.Unsetenv(k)
	}
	if pid != strconv.Itoa(os.Getpid()) || fds != "1" || names != "opgate-admin.socket" {
		return nil, errors.New("expected one socket activated by opgate-admin.socket")
	}
	f := os.NewFile(3, "opgate-admin.socket")
	if f == nil {
		return nil, errors.New("invalid activated admin descriptor")
	}
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("admin listener: %w", err)
	}
	u, ok := l.(*net.UnixListener)
	if !ok || u.Addr().Network() != "unix" || u.Addr().String() != AdminSocket {
		l.Close()
		return nil, errors.New("unexpected activated admin listener")
	}
	u.SetUnlinkOnClose(false)
	return u, nil
}

// CallAdmin exchanges one bounded request with the root-only listener.
func CallAdmin(path string, req AdminRequest) AdminResponse {
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return adminError(71, "daemon admin socket unavailable")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(45 * time.Second))
	writeErr := json.NewEncoder(c).Encode(req)
	var resp AdminResponse
	if err = json.NewDecoder(io.LimitReader(c, 64<<10)).Decode(&resp); err != nil {
		if writeErr != nil {
			return adminError(71, "admin request failed")
		}
		return adminError(71, "invalid admin response")
	}
	return resp
}

func (b *broker) serveAdmin(l *net.UnixListener) error {
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				b.adminConn(c, func(c *net.UnixConn) (int, error) { caller, err := peer.FromConn(c, ""); return caller.UID, err })
			})
		default:
			c.Close()
		}
	}
}

func (b *broker) adminConn(c *net.UnixConn, peerUID func(*net.UnixConn) (int, error)) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	uid, err := peerUID(c)
	if err != nil || uid != 0 {
		b.mu.Lock()
		b.log(audit.Event{Type: "admin-refused", Word: "denied", Result: "refused", Caller: &audit.Caller{UID: uid}})
		b.mu.Unlock()
		_ = json.NewEncoder(c).Encode(adminError(78, "admin requires a root peer"))
		// Deliver the refusal even when the client wrote concurrently.
		_ = c.CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _ = io.Copy(io.Discard, io.LimitReader(c, 4096))
		return
	}
	var req AdminRequest
	dec := json.NewDecoder(io.LimitReader(c, adminMaxBody+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		_ = json.NewEncoder(c).Encode(adminError(64, "invalid admin request"))
		return
	}
	defer clear(req.Input)
	c.SetWriteDeadline(time.Now().Add(45 * time.Second))
	resp := b.handleAdmin(req)
	_ = json.NewEncoder(c).Encode(resp)
}

func (b *broker) handleAdmin(req AdminRequest) (resp AdminResponse) {
	if req.Op == "reload" {
		if len(req.Args) != 0 && (len(req.Args) != 2 || !configKind(req.Args[0]) || !hash64.MatchString(req.Args[1])) {
			return adminError(64, "reload takes an optional config kind and digest")
		}
		if err := b.reloadChecked(b.cfgPath, b.itemsPath, b.checkBin, req.Args...); err != nil {
			b.log(audit.Event{Type: "config-reload", Result: "refused", Detail: err.Error()})
			return adminError(78, err.Error())
		}
		if len(req.Args) != 0 {
			return AdminResponse{Out: req.Args[1] + "\n"}
		}
		return AdminResponse{}
	}
	var after func() string
	req.after = &after
	b.mu.Lock()
	defer func() {
		b.mu.Unlock()
		if after != nil {
			if out := after(); resp.Code == 0 {
				resp.Out += out
			}
		}
	}()
	if b.ctx.Err() != nil {
		return adminError(71, "broker shutting down")
	}
	b.expireAdmin()
	switch req.Op {
	case "status":
		if len(req.Args) != 0 {
			return adminError(64, "status takes no arguments")
		}
		s := struct {
			grants.Status
			Pending []string `json:"pending,omitempty"`
		}{b.grants.Snapshot(), b.pendingSetup()}
		data, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			return adminError(70, "could not encode status")
		}
		return AdminResponse{Out: string(data) + "\n"}
	case "request":
		if len(req.Args) != 0 {
			return adminError(64, "invalid admin request")
		}
		return b.requestAdmin(req.Payload)
	case "validate-config":
		if len(req.Args) != 1 || !configKind(req.Args[0]) {
			return adminError(64, "invalid config kind")
		}
		transition, err := b.validateCandidate(req.Args[0], req.Input)
		if err != nil {
			return adminError(78, err.Error())
		}
		if transition {
			return AdminResponse{Out: "require-prf-transition\n"}
		}
		return AdminResponse{}
	case "consume", "approval-status":
		if len(req.Args) != 2 || !validID.MatchString(req.Args[0]) {
			return adminError(64, "invalid consume arguments")
		}
		return b.redeemAdmin(req.Args[0], req.Args[1], "", req.Op == "consume")
	case "cancel":
		if len(req.Args) != 1 || !validID.MatchString(req.Args[0]) {
			return adminError(64, "invalid cancel arguments")
		}
		id := req.Args[0]
		if a := b.admin[id]; a != nil {
			if err := b.store.RemovePending(id); err != nil {
				return adminError(70, "could not cancel request")
			}
			b.dropAdmin(id)
		}
		return AdminResponse{}
	case "enroll-code", "enroll-token", "enroll-cf-minter", "enroll-gh-minter", "enroll-pushover", "ssh-import", "ssh-new":
		target, ok := enrollmentTarget(req.Op, req.Args)
		if !ok || len(req.Input) > adminMaxSecret {
			return adminError(64, "invalid enrollment arguments")
		}
		return b.enroll(req, func() AdminResponse {
			if req.Op == "enroll-code" && len(b.store.Passkeys()) == 0 && req.RequestID == "" {
				return AdminResponse{}
			}
			r := b.redeemAdmin(req.RequestID, req.Token, target, true)
			if r.Code != 0 {
				b.log(audit.Event{Type: "admin-refused", Result: "refused", Word: "denied", Detail: req.Op})
			}
			return r
		})
	default:
		return adminError(64, "unknown admin operation")
	}
}

func validAdminPayload(p approve.Payload) bool {
	if p.Validate() != nil || len(p.Pending)+len(p.Once)+len(p.OnceTargets)+len(p.Approvals)+len(p.Deny)+len(p.Nonce)+len(p.CF)+len(p.CFRevoke)+len(p.GH)+len(p.GHRevoke) != 0 ||
		p.Unlock != nil || p.NewPasskey != nil || p.PRFRequested || !p.Exp.IsZero() {
		return false
	}
	if p.Via != "" && p.Via != approve.ViaDeploySSH {
		return false
	}
	switch p.Action {
	case "install":
		return p.Admin == "" && p.Config == nil && p.Install != nil && hash40.MatchString(p.Install.Commit) && hash64.MatchString(p.Install.SHA256)
	case "config":
		return p.Admin == "" && p.Install == nil && p.Config != nil && (p.Config.File == "opgate" || p.Config.File == "items") && hash64.MatchString(p.Config.NewSHA256)
	case "admin":
		return p.Install == nil && p.Config == nil && validAdminTarget(p.Admin)
	default:
		return false
	}
}

func (b *broker) requestAdmin(p approve.Payload) AdminResponse {
	if !validAdminPayload(p) {
		return adminError(64, "invalid approval payload")
	}
	if p.Action == "admin" && p.Admin == "enroll-code" && len(b.store.Passkeys()) == 0 {
		return AdminResponse{Out: "not-required\n"}
	}
	if p.Action == "admin" && approve.AdminNeedsSeal(p.Admin) && b.seal.RequirePRFEnabled() && !b.seal.Unlocked() &&
		!slices.ContainsFunc(b.store.Passkeys(), func(pk store.Passkey) bool { return b.seal.PRFWrapFingerprint(pk.ID) != "" }) {
		// Refuse before queuing: no approval could open the seal for it.
		return adminError(78, "the seal is closed and no registered passkey has a PRF wrap to open it; "+p.Admin+" cannot run until a passkey with a PRF wrap exists")
	}
	if len(b.admin) >= 64 {
		return adminError(71, "too many admin requests")
	}
	id, tok := randomID(16), randomID(32)
	what := p.Action
	if p.Admin != "" {
		what = p.Admin
	}
	a := &adminApproval{payload: p, digest: sha256.Sum256([]byte(tok)), expires: time.Now().Add(adminTTL)}
	raw, err := json.Marshal(p)
	if err != nil {
		return adminError(70, "could not encode approval")
	}
	row, err := b.store.AddPending(store.Pending{ID: id, Kind: store.KindAction, Action: what,
		Admin: &store.AdminApproval{Payload: raw, TokenHash: a.digest, Expires: a.expires}})
	if err != nil {
		return adminError(70, "could not queue admin approval")
	}
	b.admin[id] = a
	b.notify(row, false)
	b.wake()
	// deploy can cause requests without approval; same window as refusals.
	b.logLimited(audit.Event{Type: "admin-request", Result: "pending", Caller: &audit.Caller{UID: 0}, Detail: adminDetail(p, id)})
	return AdminResponse{Out: id + " " + tok + "\n"}
}

func (b *broker) restoreAdmin() error {
	for _, row := range b.store.AdminRequests() {
		meta := row.Admin
		if !time.Now().Before(meta.Expires) {
			if err := b.store.RemovePending(row.ID); err != nil {
				return err
			}
			continue
		}
		var payload approve.Payload
		if err := json.Unmarshal(meta.Payload, &payload); err != nil || !validAdminPayload(payload) ||
			meta.Status > store.AdminDenied || !validID.MatchString(row.ID) {
			return errors.New("invalid persisted admin request")
		}
		b.admin[row.ID] = &adminApproval{payload: payload, digest: meta.TokenHash, expires: meta.Expires, status: meta.Status}
	}
	return nil
}

func (b *broker) adminPayload(id string) (approve.Payload, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.admin[id]
	if a == nil || a.status != store.AdminPending || !grants.Live(a.expires, time.Now()) {
		return approve.Payload{}, false
	}
	return a.payload, true
}

func (b *broker) approveAdmin(p approve.Payload, pk string, prf []byte) error {
	if len(p.Once) != 1 {
		return errors.New("admin approval must reference one request")
	}
	id := p.Once[0]
	a := b.admin[id]
	if a == nil || a.status != store.AdminPending || !grants.Live(a.expires, time.Now()) {
		return errors.New("admin request is no longer pending")
	}
	signed := p
	signed.Once, signed.Nonce, signed.Exp, signed.PRFRequested = nil, nil, time.Time{}, false
	if !bytes.Equal(approve.Canonical(signed), approve.Canonical(a.payload)) {
		return errors.New("admin approval payload changed")
	}
	// An enrolment that writes sealed data keeps the approval's PRF output
	// only in PRF-only mode, the one mode where enrollmentKey reads it. The
	// output is unauthenticated: only the wrap unwrap trusts it.
	var keep []byte
	issue := ""
	if a.payload.Action == "admin" && approve.AdminNeedsSeal(a.payload.Admin) {
		switch {
		case !b.seal.RequirePRFEnabled():
			issue = "PRF-only mode started after the approval, so it holds no PRF output"
		case len(prf) == 0:
			issue = "the approval carried no PRF output (this passkey or browser did not return one)"
		case b.seal.CheckPRFWrap(pk, prf) != nil:
			issue = "the approving passkey's PRF output does not open a seal wrap (it has none yet, or it is stale)"
		default:
			keep = prf
		}
		if keep == nil && b.seal.RequirePRFEnabled() && !b.seal.Unlocked() {
			// Nothing else could open the seal right now: refuse here, so
			// the owner sees why on the page and can use another passkey.
			// The request stays pending.
			return errors.New("this enrolment needs the seal, and " + issue + "; approve it with a passkey that has a PRF wrap")
		}
	}
	if err := b.store.ResolvePending([]string{id}, nil, 0); err != nil {
		return err
	}
	a.status = store.AdminApproved
	a.prfIssue = issue
	if keep != nil {
		a.prf, a.prfPasskey = bytes.Clone(keep), pk
	}
	b.log(audit.Event{Type: "approve", Passkey: pk, Result: "ok", Detail: adminDetail(a.payload, id)})
	return nil
}

// adminDetail names what an admin approval covers: the commit and binary
// SHA-256 of an install, the file and new SHA-256 of a config change, or the
// operation.
func adminDetail(p approve.Payload, id string) string {
	switch {
	case p.Install != nil:
		return "install commit " + p.Install.Commit + " sha256 " + p.Install.SHA256 + " request " + id
	case p.Config != nil:
		return "config " + p.Config.File + " sha256 " + p.Config.NewSHA256 + " request " + id
	}
	return p.Action + " " + p.Admin + " request " + id
}

func enrollmentTarget(op string, args []string) (string, bool) {
	count, ok := map[string]int{"enroll-code": 0, "enroll-token": 2, "enroll-cf-minter": 1, "enroll-gh-minter": 1, "enroll-pushover": 0, "ssh-import": 1, "ssh-new": 1}[op]
	if !ok || len(args) != count || slices.ContainsFunc(args, func(s string) bool { return !enrollmentName.MatchString(s) }) {
		return "", false
	}
	return strings.Join(append([]string{op}, args...), " "), true
}

var enrollmentName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func validAdminTarget(target string) bool {
	if target == "restart" || target == "reload" {
		return true
	}
	parts := strings.Split(target, " ")
	_, ok := enrollmentTarget(parts[0], parts[1:])
	return ok
}

func (b *broker) redeemAdmin(id, tok, target string, consume bool) AdminResponse {
	if id == "" || tok == "" {
		return adminError(78, "operation requires a request credential")
	}
	a := b.admin[id]
	digest := sha256.Sum256([]byte(tok))
	if a == nil || subtle.ConstantTimeCompare(digest[:], a.digest[:]) != 1 || !grants.Live(a.expires, time.Now()) {
		return adminError(75, "invalid, expired or consumed approval")
	}
	switch a.status {
	case store.AdminDenied:
		return adminError(78, "approval denied")
	case store.AdminPending:
		return adminError(77, "approval pending")
	}
	if !consume {
		return AdminResponse{}
	}
	if target == "" {
		if a.payload.Action == "admin" && a.payload.Admin != "restart" && a.payload.Admin != "reload" {
			return adminError(78, "redeem enrollment with the enrollment operation")
		}
	} else if a.payload.Action != "admin" || a.payload.Admin != target {
		return adminError(78, "enrollment target does not match the approval")
	}
	published, err := b.store.ConsumeAdmin(id)
	if published {
		b.dropAdmin(id)
	}
	if err != nil {
		return adminError(70, "could not durably consume approval")
	}
	b.log(audit.Event{Type: "admin-consume", Result: "ok", Detail: adminDetail(a.payload, id)})
	return AdminResponse{}
}

func (b *broker) expireAdmin() {
	now := time.Now()
	for id, a := range b.admin {
		if grants.Live(a.expires, now) {
			continue
		}
		if err := b.store.RemovePending(id); err != nil {
			// Keep failed cleanups inaccessible and try again on a later event.
			continue
		}
		b.dropAdmin(id)
	}
}

// dropAdmin forgets an admin request and zeroes any PRF output it held.
func (b *broker) dropAdmin(id string) {
	if a := b.admin[id]; a != nil {
		clear(a.prf)
		a.prf = nil
	}
	delete(b.admin, id)
}

func (b *broker) enroll(req AdminRequest, redeem func() AdminResponse) AdminResponse {
	out := ""
	var err error
	switch req.Op {
	case "enroll-code":
		if r := redeem(); r.Code != 0 {
			return r
		}
		code := base64.RawURLEncoding.EncodeToString(randomBytes(16))
		b.codeHash = sha256.Sum256([]byte(code))
		b.codeExpiry = time.Now().Add(adminTTL)
		out = code + "\n"
	case "enroll-pushover":
		input := bytes.TrimSpace(req.Input)
		if len(input) == 0 || !utf8.Valid(input) {
			return adminError(64, "invalid Pushover token")
		}
		if r := redeem(); r.Code != 0 {
			return r
		}
		err = b.seal.PutAlways("pushover", input)
	case "enroll-token":
		input := bytes.TrimSpace(req.Input)
		name := ""
		for _, a := range b.cfg.Accounts {
			if a.Name == req.Args[0] {
				name = a.Sets[req.Args[1]]
				break
			}
		}
		if name == "" || len(input) == 0 || bytes.IndexAny(input, "\x00\r\n") >= 0 {
			return adminError(64, "invalid account, set or token")
		}
		defer b.lockIdle()
		var refused enrollmentRefused
		if err = b.enrollmentKey(req); errors.As(err, &refused) {
			return refused.AdminResponse
		}
		if err == nil {
			if r := redeem(); r.Code != 0 {
				return r
			}
			err = b.seal.Put(name, input)
			if err == nil {
				b.routesChanged()
				ctx, cancel := context.WithTimeout(b.ctx, 25*time.Second)
				defer cancel()
				// Rebuild routing before using a replaced token. The token is
				// durably saved, so a discovery failure is reported as pending
				// work, never as a failed enrolment: drop the previous unlocks
				// and let the next unlock discover again.
				failed, derr := b.discoverTokens(ctx, b.cfg, b.items)
				if derr == nil && slices.Contains(failed, opcli.TokenKey{Account: req.Args[0], Set: req.Args[1]}) {
					derr = errors.New("its own vault listing failed")
				}
				if derr != nil {
					b.discoveryPending = "pending: vault discovery after enrolling " + req.Args[0] + "/" + req.Args[1] + " failed (" + derr.Error() + "); it runs again at the next unlock"
					b.grants.Lock(grants.All())
					b.cancelOpenIfChanged()
					b.clearOnce()
				}
				out = "token saved\n"
				for _, line := range b.pendingSetup() {
					out += line + "\n"
				}
			}
		}
	case "enroll-cf-minter":
		var refused *AdminResponse
		out, refused, err = b.enrollCFMinter(req, redeem)
		if refused != nil {
			return *refused
		}
	case "enroll-gh-minter":
		var refused *AdminResponse
		out, refused, err = b.enrollGHMinter(req, redeem)
		if refused != nil {
			return *refused
		}
	case "ssh-import", "ssh-new":
		out, err = b.enrollSSH(req, func() error {
			r := redeem()
			if r.Code != 0 {
				return enrollmentRefused{r}
			}
			return nil
		})
		var refused enrollmentRefused
		if errors.As(err, &refused) {
			return refused.AdminResponse
		}
	}
	if err != nil {
		b.log(audit.Event{Type: "admin-operation", Result: "failed", Detail: req.Op})
		return adminError(70, "enrollment failed: "+err.Error())
	}
	b.log(audit.Event{Type: "admin-operation", Result: "ok", Detail: req.Op})
	return AdminResponse{Out: out}
}

type enrollmentRefused struct{ AdminResponse }

func (e enrollmentRefused) Error() string { return e.Detail }

func configKind(kind string) bool { return kind == "opgate" || kind == "items" }

func (b *broker) validateCandidate(kind string, data []byte) (bool, error) {
	if len(data) > adminMaxSecret {
		return false, errors.New("config candidate is too large")
	}
	cfg, items, err := config.LoadCandidate(b.cfgPath, b.itemsPath, kind, data)
	if err != nil {
		return false, err
	}
	if err = b.validateReload(cfg, items, b.checkBin); err != nil {
		return false, err
	}
	_, err = b.makePage(cfg, items)
	return cfg.RequirePRF && !b.seal.RequirePRFEnabled(), err
}

// enrollmentKey makes the seal available to one enrolment. An open seal
// (an unlock, grant or held --once keeps it open) is used as it is.
// Otherwise the seal opens for this operation alone: with the machine wrap,
// or in PRF-only mode with the PRF output of the request's own approval. It
// creates no unlock, grant or window; the caller's deferred lockIdle closes
// it again because nothing holds it. Every such opening is audited.
//
// The request credential is checked (not consumed) before the seal opens,
// so a wrong token neither opens it nor is audited as opening it, cannot use
// another request's PRF output, and a failure here keeps the approval
// redeemable. The caller's redeem consumes it.
func (b *broker) enrollmentKey(req AdminRequest) error {
	if b.seal.Unlocked() {
		return nil
	}
	target := strings.Join(append([]string{req.Op}, req.Args...), " ")
	if r := b.redeemAdmin(req.RequestID, req.Token, target, false); r.Code != 0 {
		b.log(audit.Event{Type: "admin-refused", Result: "refused", Word: "denied", Detail: req.Op})
		return enrollmentRefused{r}
	}
	a := b.admin[req.RequestID]
	if a.payload.Action != "admin" || a.payload.Admin != target {
		return enrollmentRefused{adminError(78, "enrollment target does not match the approval")}
	}
	passkey := ""
	if !b.seal.RequirePRFEnabled() {
		if err := b.seal.Unlock(nil, ""); err != nil {
			return err
		}
	} else {
		if len(a.prf) > 0 && !slices.ContainsFunc(b.store.Passkeys(), func(pk store.Passkey) bool { return pk.ID == a.prfPasskey }) {
			// The approving passkey was removed since: its output no longer counts.
			clear(a.prf)
			a.prf, a.prfIssue = nil, "the approving passkey was removed after the approval"
		}
		if len(a.prf) == 0 {
			issue := a.prfIssue
			if issue == "" {
				issue = "the broker restarted after the approval, which drops its PRF output"
			}
			return fmt.Errorf("the seal is closed and PRF-only mode opens it only with the approval's PRF output, but %s; nothing was written. Cancel and approve again with a passkey that has a PRF wrap, or unlock first", issue)
		}
		if err := b.seal.Unlock(a.prf, a.prfPasskey); err != nil {
			return fmt.Errorf("the approval's PRF output did not open the seal (%v); nothing was written", err)
		}
		passkey = a.prfPasskey
	}
	b.log(audit.Event{Type: "seal", Passkey: passkey, Result: "ok", Detail: "open-for " + target})
	b.cfSealOpened()
	b.ghSealOpened()
	return nil
}

// ReadInput reads a bounded root-provided admin input.
func ReadInput(r io.Reader, limit int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(bufio.NewReader(r), int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("admin input too large")
	}
	return data, nil
}

func ReadAdminFile(path string, limit int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := ReadInput(f, limit)
	defer clear(b)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", errors.New("admin file must be UTF-8")
	}
	return string(b), nil
}

func TokenFromFile(path string) (string, error) {
	data, err := ReadAdminFile(path, 44)
	if err != nil {
		return "", err
	}
	tok, ok := strings.CutSuffix(data, "\n")
	raw, decodeErr := base64.RawURLEncoding.Strict().DecodeString(tok)
	defer clear(raw)
	if !ok || decodeErr != nil || len(raw) != 32 || len(tok) != 43 {
		return "", errors.New("invalid redeem token file")
	}
	return tok, nil
}
