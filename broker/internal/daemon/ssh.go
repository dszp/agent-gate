package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/config"
	"github.com/dszp/agent-gate/broker/internal/grants"
	"github.com/dszp/agent-gate/broker/internal/manifest"
	"github.com/dszp/agent-gate/broker/internal/peer"
	"github.com/dszp/agent-gate/broker/internal/sshagent"
	"github.com/dszp/agent-gate/broker/internal/store"
)

type rateLimit struct {
	mu     sync.Mutex
	window time.Time
	count  int
}

func (l *rateLimit) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.window) >= time.Minute {
		l.window, l.count = now, 0
	}
	if l.count >= 10 {
		return false
	}
	l.count++
	return true
}

type agentLog struct {
	out   io.Writer
	limit rateLimit
}

func (l *agentLog) Write(p []byte) (int, error) {
	if agentLogLine.Match(p) {
		if l.limit.allow() {
			_, _ = fmt.Fprintln(l.out, "opgate: SSH agent refused a protocol request")
		}
		return len(p), nil
	}
	return l.out.Write(p)
}

var agentLogLine = regexp.MustCompile(`\bagent [0-9]+: `)

func routeAgentLog() func() {
	old := log.Writer()
	log.SetOutput(&agentLog{out: old})
	return func() { log.SetOutput(old) }
}

func (b *broker) closeSSH() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, l := range b.sshSockets {
		l.Close()
	}
}

func (b *broker) reconcileSSH(items *config.Items, beforeCommit func() error) error {
	added := map[string]*net.UnixListener{}
	if b.runDir == "" {
		if beforeCommit != nil {
			return beforeCommit()
		}
		return nil
	}
	committed := false
	defer func() {
		if !committed {
			for _, l := range added {
				l.Close()
			}
		}
	}()
	for name, it := range items.Items {
		if it.Kind != "ssh-group" || b.sshSockets[name] != nil {
			continue
		}
		l, err := listenUnix(filepath.Join(b.runDir, "ssh-"+name+".sock"), b.gid, 0o660)
		if err != nil {
			return err
		}
		added[name] = l
	}
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			return err
		}
	}
	for name, l := range b.sshSockets {
		if items.Items[name].Kind != "ssh-group" {
			l.Close()
			delete(b.sshSockets, name)
		}
	}
	for name, l := range added {
		b.sshSockets[name] = l
		go sshagent.ServeGroups(l, func(c net.Conn) *sshagent.Group { return b.sshGroup(name, c) })
	}
	committed = true
	return nil
}

func (b *broker) sshGroup(name string, c net.Conn) *sshagent.Group {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return nil
	}
	caller, err := peer.FromConn(u, "")
	if err != nil {
		return nil
	}
	b.mu.Lock()
	item := b.items.Items[name]
	pub := b.publicKey(name)
	b.mu.Unlock()
	var auth sshAuthorization
	group := sshagent.NewGroup(name, pub, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.ctx.Err() == nil && sameSSHItem(b.items.Items[name], item) && b.sshKeyMatches(name, pub) &&
			(item.Mode == "per-use" || b.grants.ItemUnlocked(name))
	}, func(req sshagent.SignRequest) (string, error) {
		var word string
		auth, word = b.acquireSSH(name, item, pub, u, req)
		if word != "" {
			return word, errors.New(word)
		}
		return "", nil
	}, func() (ssh.Signer, error) {
		key := auth.key
		auth.key = nil
		if key == nil {
			return nil, errors.New("key unavailable")
		}
		return key, nil
	}, func(e audit.Event) {
		e.Caller = &caller
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.ctx.Err() != nil || !b.logLimit.allow() {
			return
		}
		b.log(e)
	})
	group.SetSignGuard(func() (func() error, func(), error) {
		b.mu.Lock()
		done := func() {
			if auth.once != nil {
				b.discardOnce(auth.once.key)
				b.lockIdle()
			}
			b.mu.Unlock()
		}
		if !auth.valid(b, name, item, pub) || (item.Mode == "budget" && b.availableBudget(name, auth.lease) <= 0) {
			done()
			return nil, nil, errors.New("SSH grant ended")
		}
		return func() error {
			if !auth.valid(b, name, item, pub) {
				return errors.New("SSH grant ended")
			}
			return nil
		}, done, nil
	})
	group.SetServeAudit(func(e audit.Event) error {
		e.Caller = &caller
		if err := b.writeAudit(e); err != nil {
			return err
		}
		if item.Mode == "budget" && !b.grants.UseBudget(name) {
			return errors.New("SSH grant ended")
		}
		tier := "sensitive"
		if auth.once != nil {
			tier = "once"
		}
		b.log(audit.Event{Type: "grant-use", Item: name, Tier: tier, Result: "ok"})
		b.lockIdle()
		b.markUse(name)
		return nil
	})
	return group
}

func sameSSHItem(a, b config.Item) bool {
	return a.Kind == "ssh-group" && b.Kind == "ssh-group" && a.Mode == b.Mode && a.Storage == b.Storage && a.Ref == b.Ref && a.PublicKey == b.PublicKey && a.Uses == b.Uses
}

func (b *broker) sshKeyMatches(name string, pub ssh.PublicKey) bool {
	current := b.publicKey(name)
	return current != nil && pub != nil && bytes.Equal(current.Marshal(), pub.Marshal())
}

type sshAuthorization struct {
	key   ssh.Signer
	lease grants.Lease
	once  *waiter
	cfg   *config.Config
}

func (a sshAuthorization) valid(b *broker, name string, item config.Item, pub ssh.PublicKey) bool {
	if a.cfg != b.cfg || b.ctx.Err() != nil || !time.Now().Before(a.lease.Expiry) ||
		!sameSSHItem(b.items.Items[name], item) || !b.sshKeyMatches(name, pub) {
		return false
	}
	if item.Mode == "per-use" {
		return a.once != nil && b.onceKeys[a.once.key].expiry == a.lease.Expiry
	}
	// A consumed final budget use clears the expiry but retains its ID until relock.
	return b.grants.Lease(grants.Item(name)).ID == a.lease.ID
}

// sshReason is the pending row's reason for a per-use signature: the remote
// user and, with hostbound auth, the server host key it would authenticate
// to. The client supplies both, as it does the signed data; the page shows
// them marked as agent text.
func sshReason(req sshagent.SignRequest) string {
	// The host key comes first: it has a fixed length, and the page may cut
	// the end of a reason.
	if req.HostKey != "" {
		return fmt.Sprintf("SSH authentication to host key %s as %q", req.HostKey, req.User)
	}
	return fmt.Sprintf("SSH authentication as %q", req.User)
}

func (b *broker) acquireSSH(name string, item config.Item, pub ssh.PublicKey, c *net.UnixConn, req sshagent.SignRequest) (sshAuthorization, string) {
	b.mu.Lock()
	if b.ctx.Err() != nil || !sameSSHItem(b.items.Items[name], item) || !b.sshKeyMatches(name, pub) {
		b.mu.Unlock()
		return sshAuthorization{}, "locked"
	}
	var once *waiter
	var keepOnce bool
	if item.Mode == "per-use" {
		// SSH agent sockets are local only; a remote cannot reach them.
		if b.waitSlotsFull("") {
			b.mu.Unlock()
			return sshAuthorization{}, "not_approved"
		}
		if time.Now().Before(b.store.DeniedUntil("", "ssh-sign "+name)) {
			b.mu.Unlock()
			return sshAuthorization{}, "denied"
		}
		row, err := b.store.AddPending(store.Pending{Kind: store.KindAction, Action: "ssh-sign " + name, Reason: sshReason(req), DenyKey: "ssh-sign " + name, Sensitive: true, Waiting: 1})
		if err != nil {
			b.mu.Unlock()
			if errors.Is(err, store.ErrPendingFull) {
				return sshAuthorization{}, "unavailable"
			}
			return sshAuthorization{}, "internal"
		}
		b.takeWaitSlot("")
		defer b.releaseWaitSlot("")
		once = b.addWaiter(row)
		defer func() {
			if !keepOnce {
				b.releaseWaiter(row.ID, once)
			}
		}()
		timeout := min(b.cfg.WaitMax, 5*time.Minute)
		b.notify(row, true)
		b.mu.Unlock()
		ctx, cancel := sshWaitContext(b.ctx, c)
		defer cancel()
		if r := b.waitFor(ctx, timeout, row, once); r.Word != "" {
			return sshAuthorization{}, r.Word
		}
		b.mu.Lock()
		if ctx.Err() != nil || !sameSSHItem(b.items.Items[name], item) || !b.sshKeyMatches(name, pub) {
			b.mu.Unlock()
			return sshAuthorization{}, "locked"
		}
	}
	defer b.mu.Unlock()
	defer b.lockIdle()
	auth := sshAuthorization{cfg: b.cfg, lease: b.grants.Lease(grants.Item(name)), once: once}
	if once != nil {
		auth.lease.Expiry = b.onceKeys[once.key].expiry
	}
	if !auth.valid(b, name, item, pub) {
		return sshAuthorization{}, "locked"
	}
	ctx, cancel := context.WithDeadline(b.ctx, auth.lease.Expiry)
	defer cancel()
	key, err := b.sshSigner(ctx, item)
	if err != nil {
		return sshAuthorization{}, "key-unavailable"
	}
	if !auth.valid(b, name, item, pub) {
		return sshAuthorization{}, "locked"
	}
	if !bytes.Equal(key.PublicKey().Marshal(), pub.Marshal()) {
		return sshAuthorization{}, "key-unavailable"
	}
	keepOnce = true
	auth.key = key
	return auth, ""
}

func sshWaitContext(ctx context.Context, c *net.UnixConn) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	raw, err := c.SyscallConn()
	if err != nil {
		cancel()
		return ctx, cancel
	}
	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				var closed bool
				err := raw.Control(func(fd uintptr) {
					fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
					n, _ := unix.Poll(fds, 0)
					closed = n > 0
				})
				if err != nil || closed {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

func (b *broker) publicKey(name string) ssh.PublicKey {
	item := b.items.Items[name]
	p := []byte(item.PublicKey)
	if item.Storage != "vault" {
		var err error
		p, err = os.ReadFile(filepath.Join(b.stateDir, pubFileName(item)))
		if err != nil {
			return nil
		}
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(p)
	if err != nil {
		return nil
	}
	return key
}

func (b *broker) sshSigner(ctx context.Context, item config.Item) (ssh.Signer, error) {
	var data []byte
	var err error
	if item.Storage == "vault" {
		ref, parseErr := manifest.ParseRef(item.Ref)
		if parseErr != nil {
			return nil, parseErr
		}
		key, ok := (vaults{b.names}).ByID(ref.Vault)
		if !ok || key.Set != "sensitive" {
			return nil, errors.New("SSH key must be in a sensitive vault")
		}
		token, getErr := b.seal.Get(tokenName(b.cfg, key))
		if getErr != nil {
			return nil, getErr
		}
		defer clear(token)
		runner := b.runner(b.cfg)
		b.mu.Unlock()
		data, err = runner.Read(ctx, token, item.Ref)
		b.mu.Lock()
	} else {
		data, err = b.seal.Get(sealedSSHName(item.Name))
	}
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return ssh.ParsePrivateKey(data)
}

func (b *broker) enrollSSH(req AdminRequest, redeem func() error) (string, error) {
	name := req.Args[0]
	item, ok := b.items.Items[name]
	// A git-sign item keeps its key exactly as a sealed SSH group does.
	if !ok || (item.Kind != "ssh-group" && item.Kind != "git-sign") || item.Storage == "vault" {
		return "", errors.New("no such sealed SSH group or git-sign item")
	}
	var key any
	if req.Op == "ssh-new" {
		key, _ = sshagent.Generate()
	} else {
		input := bytes.TrimSuffix(req.Input, []byte("\n"))
		cut := bytes.LastIndexByte(input, '\n')
		if cut < 0 {
			return "", errors.New("expected PEM and passphrase line")
		}
		var err error
		key, err = sshagent.ParseImport(input[:cut+1], input[cut+1:])
		if err != nil {
			return "", errors.New("cannot parse private key")
		}
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", errors.New("cannot encode private key")
	}
	defer clear(der)
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(data)
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return "", errors.New("cannot prepare private key")
	}
	defer b.lockIdle()
	if err = b.enrollmentKey(req); err != nil {
		return "", err
	}
	if err = redeem(); err != nil {
		return "", err
	}
	if err = b.seal.Put(sealedKeyName(item), data); err != nil {
		return "", err
	}
	pub := ssh.MarshalAuthorizedKey(signer.PublicKey())
	if err = b.writeKeyFile(pubFileName(item), pub); err != nil {
		return "", err
	}
	b.grants.Lock(grants.Item(name))
	for _, row := range b.store.Pending() {
		if signsFor(row.Action, name) {
			b.answer(row.ID, "locked", false)
		}
	}
	b.log(audit.Event{Type: map[bool]string{true: "key-generate", false: "key-import"}[req.Op == "ssh-new"], Item: name, Result: "ok"})
	if req.Op == "ssh-new" {
		return string(pub), nil
	}
	return "", nil
}

// writeKeyFile atomically replaces one public key file in the state
// directory.
func (b *broker) writeKeyFile(file string, pub []byte) error {
	f, err := os.CreateTemp(b.stateDir, ".ssh-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(pub); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(b.stateDir, file))
}

// sealedKeyName and pubFileName are where a sealed key and its public key
// live. Each kind has its own names, so an item whose kind changes between
// ssh-group and git-sign finds no key and must be enrolled again: a key the
// owner enrolled to sign logins never starts signing tags, or the reverse.
func sealedKeyName(item config.Item) string {
	if item.Kind == "git-sign" {
		id := sha256.Sum256([]byte(item.Name))
		return fmt.Sprintf("git-%x", id[:24])
	}
	return sealedSSHName(item.Name)
}

func pubFileName(item config.Item) string {
	if item.Kind == "git-sign" {
		return "git-" + item.Name + ".pub"
	}
	return "ssh-" + item.Name + ".pub"
}

func sealedSSHName(name string) string {
	id := sha256.Sum256([]byte(name))
	return fmt.Sprintf("ssh-%x", id[:24])
}
