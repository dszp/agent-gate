// Package daemon wires the broker's local clients, approval page and admin
// listener to the same grants, sealed values and persistent state.
package daemon

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/cfapi"
	"github.com/dszp/agent-gate/broker/internal/cfmint"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/ghapi"
	"github.com/dszp/agent-gate/broker/internal/ghmint"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/notify"
	"github.com/dszp/agent-gate/broker/internal/opcli"
	"github.com/dszp/agent-gate/broker/internal/rpc"
	"github.com/dszp/agent-gate/broker/internal/seal"
	"github.com/dszp/agent-gate/broker/internal/store"
	"github.com/dszp/agent-gate/broker/internal/web"
)

const (
	AdminSocket  = "/run/opgate-admin/admin.sock"
	clientSocket = "opgate.sock"
)

type Listener interface{ Listen() (net.Listener, error) }

// Local is for development. With no explicit WhoIs it denies every caller.
type Local struct {
	Addr      string
	AdminPath string
	WhoIs     func(string) (string, error)
}

func (l Local) Listen() (net.Listener, error) { return net.Listen("tcp", l.Addr) }

type clock struct{}

func (clock) Now() time.Time { return time.Now() }

type broker struct {
	displayWake        chan struct{}
	displayDone        chan struct{}
	displayRefresh     bool
	openWork           map[*openInvocation]struct{}
	budgetReservations map[budgetReservation]int
	webMu              sync.RWMutex
	decisionMu         web.DecisionLock // shared by every origin's page
	events             *web.Events      // change pings to open pages, shared by every origin's page
	ctx                context.Context
	mu                 sync.Mutex
	cfg                *config.Config
	items              *config.Items
	remotes            map[int]config.Remote // by UID, guarded by mu
	userNames          map[int]string        // UID -> system user name, guarded by mu; cleared on reload
	store              *store.Store
	seal               *seal.Store
	grants             *grants.State
	audit              *audit.Log
	// auditHook is the audit writer: al.Write, or a test's replacement.
	// It is read without b.mu by background goroutines, so it is atomic;
	// tests swap it with setWriteAudit.
	auditHook atomic.Pointer[func(audit.Event) error]
	// bg tracks the goroutines the broker starts for Cloudflare work
	// (verify at arm, change and stored mints, item deletes, cleanup). Run
	// waits for it, outside b.mu, before the audit log closes; each one
	// runs under b.ctx, so it ends soon after cancel.
	bg                 sync.WaitGroup
	salt               []byte
	stateDir           string
	pinOpBin           bool
	page               http.Handler
	whoIs              func(string) (string, error)
	names              store.NameCache
	writeRoutes        map[string]map[string][]store.TokenRef
	pusher             *notify.Pushover
	changed            chan struct{}
	recentUse          map[string]time.Time
	warned             map[string]time.Time
	waiters            map[string][]*waiter
	nwait              map[string]int // waiting connections by origin ("" for this host)
	onceKeys           map[string]onceGrant
	waitOwners         map[string]*waiter
	outcomes           map[string]outcome // recent decisions on requests, for the wait op
	settled            chan struct{}      // closed and replaced whenever an outcome is recorded
	nwatch             int
	admin              map[string]*adminApproval
	cfgPath, itemsPath string
	checkBin           func(string) error
	codeHash           [32]byte
	codeExpiry         time.Time
	sshSockets         map[string]*net.UnixListener
	runDir             string
	gid                int
	logLimit           rateLimit
	manifestSlots      chan struct{}
	notifySlots        chan struct{}
	// missing caches refs 1Password reported absent, by account and ref.
	missing map[string]miss
	// routeGen counts token and route changes; see routesChanged.
	routeGen uint64
	// refusals rate-limits refused-request events per caller UID.
	refusals map[int]*refusalWindow
	// refIDUse counts ref-id lookups per caller in the current minute.
	refIDUse map[refIDCaller]*refIDWindow
	// discoveryPending explains routing a token enrolment could not finish.
	discoveryPending string
	// cf manages Cloudflare minting tokens. cfAPI is the client it calls,
	// read at call time so a test can replace it. cfCfg is the [cloudflare]
	// section, republished on every reload so goroutines read it without b.mu.
	cf    *cfmint.Manager
	cfAPI cfapi.Client
	cfCfg atomic.Pointer[config.Cloudflare]
	// cfKick wakes cfWorker for a pass.
	cfKick chan struct{}
	// gh manages GitHub App installation tokens, as cf does Cloudflare's:
	// ghAPI is read at call time, ghCfg is the [github] section republished
	// on every reload, and ghKick wakes ghWorker.
	gh     *ghmint.Manager
	ghAPI  ghapi.Client
	ghCfg  atomic.Pointer[config.GitHub]
	ghKick chan struct{}
}

func newBroker(ctx context.Context, cfgPath, itemsPath, stateDir, auditDir string, checkBin func(string) error) (*broker, error) {
	cfg, items, err := config.Load(cfgPath, itemsPath)
	if err != nil {
		return nil, err
	}
	if err = checkBin(cfg.OpBin); err != nil {
		return nil, err
	}
	// op's HOME (Runner.Home); op would otherwise create it with its own
	// mode on first use.
	if err := prepareDir(filepath.Join(stateDir, "ophome"), -1, 0o700); err != nil {
		return nil, err
	}
	st, err := store.Open(filepath.Join(stateDir, "state"))
	if err != nil {
		return nil, err
	}
	ss, err := seal.Open(filepath.Join(stateDir, "sealed"))
	if err != nil {
		return nil, err
	}
	if _, err = validateSensitive(cfg, items, st.Names(), ss.Has); err != nil {
		return nil, err
	}
	if err = validateRemotes(cfg, items); err != nil {
		return nil, err
	}
	proofs := map[string]string{}
	for _, pk := range st.Passkeys() {
		proofs[pk.ID] = ""
		if pk.WrapDurable {
			proofs[pk.ID] = pk.VerifiedWrap
		}
	}
	sweepDeferred, err := ss.SweepPRFWraps(proofs)
	if err != nil {
		return nil, err
	}
	salt, err := ss.PRFSalt()
	if err != nil {
		return nil, err
	}
	al, err := audit.Open(auditDir, 10<<20, 5)
	if err != nil {
		return nil, err
	}
	b := &broker{ctx: ctx, cfg: cfg, items: items, remotes: remoteMap(cfg.Remotes), store: st, seal: ss, audit: al, salt: salt, stateDir: stateDir,
		names: st.Names(), changed: make(chan struct{}, 1), waiters: map[string][]*waiter{}, onceKeys: map[string]onceGrant{}, waitOwners: map[string]*waiter{}, outcomes: map[string]outcome{}, settled: make(chan struct{}),
		admin: map[string]*adminApproval{}, cfgPath: cfgPath, itemsPath: itemsPath, checkBin: checkBin, sshSockets: map[string]*net.UnixListener{},
		displayWake: make(chan struct{}, 1), displayDone: make(chan struct{}), manifestSlots: make(chan struct{}, 8), notifySlots: make(chan struct{}, 16), gid: -1, recentUse: map[string]time.Time{}, warned: map[string]time.Time{}}
	b.setWriteAudit(al.Write)
	b.writeRoutes = b.names.Routes
	if err := b.dropSignatureRows(); err != nil {
		return nil, err
	}
	b.missing = map[string]miss{}
	b.events = web.NewEvents()
	st.SetOnChange(b.events.Notify)
	if sweepDeferred {
		b.log(audit.Event{Type: "wrap-sweep-deferred", Result: "deferred", Detail: "a registered PRF wrap is unproven; orphaned wraps kept"})
	}
	if ss.ResumedRequirePRF() {
		b.log(audit.Event{Type: "require-prf", Result: "ok", Detail: "completed an interrupted switch to PRF-only at startup"})
	}
	if cfg.RequirePRF && !ss.RequirePRFEnabled() {
		// Not refused: the machine wrap stays until a PRF unlock finds every
		// passkey ready, so a passkey enrolled meanwhile can still prove one.
		if err := b.prfTransitionReady(); err != nil {
			b.log(audit.Event{Type: "require-prf", Result: "deferred", Detail: err.Error()})
		}
	}
	b.grants = grants.New(clock{}, b.wake)
	if err = b.restoreAdmin(); err != nil {
		al.Close()
		return nil, err
	}
	b.whoIs = verifiedWhoIs(nil)
	if b.page, err = b.makePage(cfg, items); err != nil {
		al.Close()
		return nil, err
	}
	b.pusher = b.newPusher(cfg)
	b.initCF(items)
	b.initGH(items)
	// GitHub grants of a remote removed or re-defined while the broker was
	// stopped end before it serves; a failure to record that stops it.
	if err := b.withdrawRemoteGH(cfg.Remotes, nil); err != nil {
		al.Close()
		return nil, err
	}
	go b.displayWorker()
	return b, nil
}

func validateOpBin(path string) error {
	f, err := opcli.OpenTrusted(path)
	if err != nil {
		return fmt.Errorf("op_bin: %w", err)
	}
	return f.Close()
}

func (b *broker) wake() {
	b.kickCF()
	b.kickGH()
	b.events.Notify()
	select {
	case b.changed <- struct{}{}:
	default:
	}
}

// writeAudit writes one audit event through the current hook.
func (b *broker) writeAudit(e audit.Event) error { return (*b.auditHook.Load())(e) }

// setWriteAudit replaces the audit writer (a test seam). It is safe while
// background goroutines log.
func (b *broker) setWriteAudit(f func(audit.Event) error) { b.auditHook.Store(&f) }

// auditWriter returns the current audit writer, to wrap or restore it.
func (b *broker) auditWriter() func(audit.Event) error { return *b.auditHook.Load() }

func (b *broker) log(e audit.Event) {
	if err := b.writeAudit(e); err != nil {
		log.Printf("opgate audit: %v", err)
	}
}

func randomBytes(n int) []byte { buf := make([]byte, n); _, _ = rand.Read(buf); return buf }
func randomID(n int) string    { return base64.RawURLEncoding.EncodeToString(randomBytes(n)) }

// The handler applies the current wait_max so a reload can change it. Leave
// headroom for rpc.Serve to add its processing budget.
const maxRPCWait = time.Duration(1<<63-1) - 25*time.Second

func (b *broker) maintenance() {
	for {
		b.mu.Lock()
		for _, target := range b.grants.Sweep() {
			if target == grants.Tier("arm") {
				// The arm's daily tokens go now, not at the hourly pass.
				b.kickCF()
				b.kickGH()
			}
			e := audit.Event{Type: "grant-expire", Result: "expired"}
			if target.Kind == "tier" {
				e.Tier = target.Name
			} else {
				e.Item = target.Name
			}
			b.log(e)
		}
		b.cancelOpenIfChanged()
		for key, grant := range b.onceKeys {
			if !grants.Live(grant.expiry, time.Now()) {
				b.discardOnce(key)
			}
		}
		b.expireAdmin()
		staleAt := b.expireStalePending()
		b.lockIdle()
		next, ok := b.grants.NextExpiry()
		if !staleAt.IsZero() && (!ok || staleAt.Before(next)) {
			next, ok = staleAt, true
		}
		for _, grant := range b.onceKeys {
			if !ok || grant.expiry.Before(next) {
				next, ok = grant.expiry, true
			}
		}
		if warning := b.warnExpiring(); !warning.IsZero() && (!ok || warning.Before(next)) {
			next, ok = warning, true
		}
		for _, a := range b.admin {
			expiry := maxTime(a.expires, time.Now().Add(100*time.Millisecond))
			if !ok || expiry.Before(next) {
				next, ok = expiry, true
			}
		}
		b.mu.Unlock()
		var tc <-chan time.Time
		var timer *time.Timer
		if ok {
			timer = time.NewTimer(max(time.Until(next), time.Millisecond))
			tc = timer.C
		}
		select {
		case <-b.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-b.changed:
		case <-tc:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// pendingTTL is how long a pending row nobody waits on stays queued after
// its last request. Without it an agent could hold the queue's 200 rows
// indefinitely and real requests would get unavailable.
var pendingTTL = 24 * time.Hour

// expireStalePending drops agent rows with no waiter whose last request is
// older than pendingTTL, and returns when the next one is due. It needs b.mu.
func (b *broker) expireStalePending() time.Time {
	now := time.Now()
	var next time.Time
	for _, p := range b.store.Pending() {
		if b.admin[p.ID] != nil || len(b.waiters[p.ID]) > 0 || b.waitOwners[p.ID] != nil {
			continue
		}
		due := p.Last.Add(pendingTTL)
		if now.Before(due) {
			if next.IsZero() || due.Before(next) {
				next = due
			}
			continue
		}
		if err := b.store.RemovePending(p.ID); err != nil {
			continue // retried at the next pass
		}
		b.settle(p.ID, outcomeExpired)
		b.log(audit.Event{Type: "pending-expire", Result: "expired", Project: p.Project, Ref: p.Ref, Account: p.Account, Detail: p.ID})
	}
	return next
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (b *broker) lockIdle() {
	st := b.grants.Snapshot()
	if st.Arm.IsZero() && st.Open.IsZero() && len(st.RemoteOpen) == 0 && len(st.Items) == 0 && len(b.onceKeys) == 0 {
		b.seal.Lock()
	}
}

func devListener(l Listener) (Local, bool) {
	switch l := l.(type) {
	case Local:
		return l, true
	case *Local:
		return *l, true
	default:
		return Local{}, false
	}
}

// Run serves until ctx is cancelled or one of the required listeners fails.
func Run(ctx context.Context, cfgPath, itemsPath, stateDir, runDir string, listen Listener) error {
	return run(ctx, cfgPath, itemsPath, stateDir, runDir, listen, validateOpBin, true)
}

func run(ctx context.Context, cfgPath, itemsPath, stateDir, runDir string, listen Listener, checkBin func(string) error, pinOpBin bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	dev, isDev := devListener(listen)
	gid := -1
	auditDir := filepath.Join(stateDir, "audit")
	if !isDev {
		auditDir = "/var/log/opgate"
		g, err := user.LookupGroup("opgate-clients")
		if err != nil {
			return err
		}
		gid, err = strconv.Atoi(g.Gid)
		if err != nil {
			return err
		}
	}
	if err := prepareDir(runDir, gid, 0o750); err != nil {
		return err
	}
	if err := prepareDir(auditDir, gid, 0o750|os.ModeSetgid); err != nil {
		return err
	}
	b, err := newBroker(ctx, cfgPath, itemsPath, stateDir, auditDir, checkBin)
	if err != nil {
		return err
	}
	b.pinOpBin = pinOpBin
	defer func() {
		cancel()
		<-b.displayDone
		b.audit.Close()
	}()
	b.runDir, b.gid = runDir, gid
	if gid >= 0 {
		for _, path := range b.audit.Paths() {
			if err := os.Chown(path, -1, gid); err != nil {
				return err
			}
		}
	}
	if listen == nil {
		listen = &TSNet{Hostname: b.cfg.TSHostname, StateDir: b.cfg.TSStateDir}
	}
	if ts, ok := listen.(*TSNet); ok {
		if ts.StateDir == "" {
			ts.StateDir = filepath.Join(stateDir, "tsnet")
		}
		defer ts.close()
	}
	if isDev {
		b.whoIs = verifiedWhoIs(dev.WhoIs)
	}
	client, err := listenUnix(filepath.Join(runDir, clientSocket), gid, 0o660)
	if err != nil {
		return err
	}
	defer client.Close()
	var admin *net.UnixListener
	if !isDev {
		admin, err = activatedAdmin()
	} else if dev.AdminPath != "" {
		admin, err = listenUnix(dev.AdminPath, -1, 0o600)
	}
	if err != nil {
		return err
	}
	if admin != nil {
		defer admin.Close()
	}
	pageListener, err := listen.Listen()
	if err != nil {
		return err
	}
	defer pageListener.Close()
	if ts, ok := listen.(*TSNet); ok {
		b.whoIs = verifiedWhoIs(ts.whoIs)
	}
	b.page, err = b.makePage(b.cfg, b.items)
	if err != nil {
		return err
	}
	if err = b.reconcileSSH(b.items, nil); err != nil {
		return err
	}
	defer b.closeSSH()

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	restoreLog := routeAgentLog()
	defer restoreLog()
	b.log(audit.Event{Type: "startup", Result: "ok"})
	defer b.log(audit.Event{Type: "shutdown", Result: "ok"})
	// Before the worker and the listeners: the backfill gives legacy token
	// records their minter's kind and account before anything can delete
	// one, and the check flags what the config no longer reaches.
	b.cfFlagMinters()
	var wg sync.WaitGroup
	results := make(chan error, 3)
	start := func(fn func() error) {
		wg.Go(func() { results <- fn() })
	}
	wg.Go(b.maintenance)
	wg.Go(b.cfWorker)
	wg.Go(b.ghWorker)
	start(func() error {
		return rpc.Serve(ctx, client, b, rpc.Limits{WaitMax: maxRPCWait, MaxConns: 64, MaxPerUID: 16})
	})
	if admin != nil {
		start(func() error { return b.serveAdmin(admin) })
	}
	httpServer := &http.Server{Handler: http.HandlerFunc(b.servePage), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second}
	start(func() error { return httpServer.Serve(pageListener) })
	// The listeners are up: deal with what the last run left at Cloudflare.
	b.cfStartupCleanup()
	b.ghStartupCleanup()
	defer func() {
		cancel()
		if admin != nil {
			admin.Close()
		}
		b.events.Close()
		httpServer.Close()
		// Outside b.mu: a background goroutine may need it to finish.
		b.bg.Wait()
		b.webMu.Lock()
		defer b.webMu.Unlock()
		b.mu.Lock()
		b.grants.Lock(grants.All())
		b.cancelOpenIfChanged()
		b.clearOnce()
		if b.cfCfg.Load().Active() {
			// Minted tokens end with the broker. The minters are already
			// in memory, so this needs no seal; it runs without b.mu (a
			// network call) and after the lock above, so a mint still in
			// flight is discarded rather than recorded. A host with no
			// minter keeps b.mu from the lock to the seal, as before.
			b.mu.Unlock()
			cfCtx, cfCancel := context.WithTimeout(context.Background(), cfShutdownTimeout)
			_ = b.cf.Lock(cfCtx, "")
			cfCancel()
			b.mu.Lock()
		}
		if b.ghPresent() {
			// GitHub tokens end with the broker too, revoked from memory
			// without the seal and without b.mu (network calls). One left
			// live has a revocation record the next start opens.
			b.mu.Unlock()
			b.ghShutdown()
			b.mu.Lock()
		}
		b.seal.Lock()
		b.mu.Unlock()
		wg.Wait()
		// A request served before its listener stopped may have started one.
		b.bg.Wait()
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-results:
			if ctx.Err() != nil {
				return nil
			}
			if err == nil {
				return errors.New("opgate listener stopped unexpectedly")
			}
			return err
		case <-hup:
			if err := b.reloadChecked(cfgPath, itemsPath, checkBin); err != nil {
				b.log(audit.Event{Type: "config-reload", Result: "refused", Detail: err.Error()})
			}
		}
	}
}

func prepareDir(path string, gid int, mode os.FileMode) error {
	if err := os.MkdirAll(path, mode.Perm()); err != nil {
		return err
	}
	if gid >= 0 {
		if err := os.Chown(path, -1, gid); err != nil {
			return err
		}
	}
	return ensureMode(path, mode)
}

// chmod is os.Chmod, replaceable in tests.
var chmod = os.Chmod

// ensureMode sets path's permission and setgid bits to mode, calling chmod
// only when they differ. The unit's RestrictSUIDSGID=yes makes any chmod that
// sets S_ISGID fail with EPERM, so a setgid bit the daemon needs must already
// be in place: install.sh creates the audit directory as 2750. Outside
// that sandbox (tests, a manual run) the chmod can still add it.
func ensureMode(path string, mode os.FileMode) error {
	const bits = os.ModePerm | os.ModeSetgid
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&bits == mode&bits {
		return nil
	}
	if err := chmod(path, mode&bits); err != nil {
		if mode&os.ModeSetgid != 0 {
			return fmt.Errorf("%w (want %v; under systemd the daemon cannot set setgid, rerun install.sh)", err, mode&bits)
		}
		return err
	}
	return nil
}

func listenUnix(path string, gid int, mode os.FileMode) (*net.UnixListener, error) {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if gid >= 0 {
		err = os.Chown(path, -1, gid)
	}
	if err == nil {
		err = os.Chmod(path, mode)
	}
	if err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (b *broker) reloadChecked(cfgPath, itemsPath string, check func(string) error, expected ...string) error {
	b.webMu.Lock()
	defer b.webMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	var cfg *config.Config
	var items *config.Items
	var err error
	if len(expected) != 0 {
		path := cfgPath
		if expected[0] == "items" {
			path = itemsPath
		}
		file, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if fmt.Sprintf("%x", sha256.Sum256(file)) != expected[1] {
			return errors.New("installed config digest differs from the approved digest")
		}
		cfg, items, err = config.LoadCandidate(cfgPath, itemsPath, expected[0], file)
	} else {
		cfg, items, err = config.Load(cfgPath, itemsPath)
	}
	if err != nil {
		return err
	}
	if err = b.validateReload(cfg, items, check); err != nil {
		return err
	}
	h, err := b.makePage(cfg, items)
	if err != nil {
		return err
	}
	// A remote whose [remote.*] entry is removed or changed is withdrawn,
	// so a machine later configured under the same name inherits nothing.
	withdrawn := map[string]bool{}
	for _, r := range b.cfg.Remotes {
		if !slices.Contains(cfg.Remotes, r) {
			withdrawn[r.Name] = true
		}
	}
	// Its GitHub access ends first: the store write can fail, and a failure
	// must reject the reload before any of its other effects (SSH
	// reconciliation, the PRF switch, grant locks, cancelled requests).
	if err := b.withdrawRemoteGH(cfg.Remotes, withdrawn); err != nil {
		return err
	}
	if err = b.reconcileSSH(items, func() error {
		if cfg.RequirePRF && !b.seal.RequirePRFEnabled() {
			if err := b.prfTransitionReady(); err != nil {
				return err
			}
			if err := b.seal.RequirePRF(b.prfEvidence()); err != nil {
				return err
			}
			b.log(audit.Event{Type: "require-prf", Result: "ok", Detail: "switched to PRF-only on reload"})
			return nil
		}
		// A marker from an interrupted transition is completed and verified
		// before this reload can report success.
		done, err := b.seal.CompleteRequirePRF()
		if done {
			b.log(audit.Event{Type: "require-prf", Result: "ok", Detail: "completed an interrupted switch to PRF-only on reload"})
		}
		return err
	}); err != nil {
		return err
	}
	if !reflect.DeepEqual(b.cfg.Accounts, cfg.Accounts) || b.cfg.OpBin != cfg.OpBin || b.cfg.RequirePRF != cfg.RequirePRF {
		b.grants.Lock(grants.All())
		b.cancelOpenIfChanged()
		b.clearOnce()
		b.seal.Lock()
		b.writeRoutes = nil
		b.routesChanged()
	}
	for name, item := range b.items.Items {
		if next, ok := items.Items[name]; !ok || !reflect.DeepEqual(item, next) {
			b.grants.Lock(grants.Item(name))
			for _, p := range b.store.Pending() {
				if signsFor(p.Action, name) || (item.Ref != "" && sameItem(item.Ref, p.Ref)) {
					b.answer(p.ID, "locked", false)
				}
			}
			if !ok || next.Mode == "per-use" {
				// An unlock request for an item that can no longer be
				// unlocked as a window has nothing left to approve.
				b.clearUnlockRequests([]string{name}, "")
			}
		}
	}
	for _, tier := range []string{"arm", "open"} {
		if b.cfg.Tiers[tier] != cfg.Tiers[tier] {
			b.grants.Lock(grants.Tier(tier))
		}
	}
	// A remote window ends when the open tier changes, as this host's does,
	// and when the remote is withdrawn.
	for _, r := range b.cfg.Remotes {
		if b.cfg.Tiers["open"] != cfg.Tiers["open"] || withdrawn[r.Name] {
			b.grants.Lock(grants.OpenTier(r.Name))
		}
	}
	if b.cfg.PushoverUser != cfg.PushoverUser || b.cfg.NotifyMax != cfg.NotifyMax || b.cfg.NotifyWindow != cfg.NotifyWindow {
		b.pusher = b.newPusher(cfg)
	}
	b.clearOnce()
	b.cfg, b.items, b.page, b.remotes = cfg, items, h, remoteMap(cfg.Remotes)
	b.cfCfg.Store(items.Cloudflare)
	b.ghCfg.Store(items.GitHub)
	b.userNames = nil
	b.withdrawRemoteRequests(cfg.Remotes, withdrawn)
	// Open streams were admitted by the old page; pages reconnect and are
	// checked against the new allowed_nodes.
	b.events.Reset()
	b.cancelOpenIfChanged()
	b.lockIdle()
	b.log(audit.Event{Type: "config-reload", Result: "ok"})
	return nil
}

func (b *broker) validateReload(cfg *config.Config, items *config.Items, check func(string) error) error {
	if err := check(cfg.OpBin); err != nil {
		return err
	}
	if _, err := validateSensitive(cfg, items, b.names, b.seal.Has); err != nil {
		return err
	}
	if err := validateRemotes(cfg, items); err != nil {
		return err
	}
	if err := checkCFMinters(b.items.Cloudflare, items.Cloudflare, b.store.CF(), time.Now()); err != nil {
		return err
	}
	if err := checkGHMinters(b.items.GitHub, items.GitHub, b.store.GH()); err != nil {
		return err
	}
	for _, item := range items.Items {
		if item.Kind != "op-ref" && (item.Kind != "ssh-group" || item.Storage != "vault") {
			continue
		}
		ref, _ := manifest.ParseRef(item.Ref) // checked by validateSensitive
		key, _ := (vaults{b.names}).ByID(ref.Vault)
		if tokenName(cfg, key) != tokenName(b.cfg, key) {
			return fmt.Errorf("item %q: vault inventory belongs to the currently enrolled sensitive token", item.Name)
		}
	}
	if cfg.RequirePRF && !b.seal.RequirePRFEnabled() {
		if err := b.prfTransitionReady(); err != nil {
			return err
		}
		if !b.seal.PRFUnlocked() {
			return errors.New("require_prf needs an active PRF unlock")
		}
	}
	return nil
}

func (b *broker) newPusher(cfg *config.Config) *notify.Pushover {
	return &notify.Pushover{Token: func() ([]byte, error) { return b.seal.GetAlways("pushover") }, User: cfg.PushoverUser, Clock: clock{},
		NotifyMax: min(10, cfg.NotifyMax), NotifyWindow: max(10*time.Minute, cfg.NotifyWindow)}
}

// servePage records the request's arrival before waiting behind a reload,
// and gives up that wait at web.AdmissionMax, so neither admission wait can
// push a decision past the write deadline.
func (b *broker) servePage(w http.ResponseWriter, r *http.Request) {
	defer b.crashOnPanic()
	arrived := time.Now()
	if !b.rlockWebBy(arrived.Add(web.AdmissionMax)) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path == "/api/events" {
		// An event stream stays open for as long as the page does. Holding
		// webMu for it would stall every reload behind open pages, so the
		// stream runs on the page that admitted it and a reload ends it
		// (Events.Reset). The epoch read with the page makes a stream that
		// subscribes after that Reset fail instead of outliving it.
		page, epoch := b.page, b.events.Epoch()
		b.webMu.RUnlock()
		r = web.WithEventsEpoch(r, epoch)
		if b.ctx.Err() != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		page.ServeHTTP(w, r)
		return
	}
	defer b.webMu.RUnlock()
	r = web.WithArrival(r, arrived)
	if b.ctx.Err() != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	b.page.ServeHTTP(w, r)
}

// rlockWebBy takes webMu for reading unless deadline passes first. A late
// acquisition by the helper goroutine is released at once.
func (b *broker) rlockWebBy(deadline time.Time) bool {
	if b.webMu.TryRLock() {
		return true
	}
	got, abandoned := make(chan struct{}), make(chan struct{})
	go func() {
		b.webMu.RLock()
		select {
		case got <- struct{}{}:
		case <-abandoned:
			b.webMu.RUnlock()
		}
	}()
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-got:
		return true
	case <-t.C:
		close(abandoned)
		return false
	}
}

func (b *broker) hasPasskey(id string) bool {
	return slices.ContainsFunc(b.store.Passkeys(), func(pk store.Passkey) bool { return pk.ID == id })
}
