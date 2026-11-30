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
	var signer ssh.Signer
	group := sshagent.NewGroup(name, pub, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.ctx.Err() == nil && sameSSHItem(b.items.Items[name], item) && b.sshKeyMatches(name, pub) &&
			(item.Mode == "per-use" || b.grants.ItemUnlocked(name))
	}, func() (string, error) {
		var word string
		signer, word = b.acquireSSH(name, item, pub, u)
		if word != "" {
			return word, errors.New(word)
		}
		return "", nil
	}, func() (ssh.Signer, error) {
		key := signer
		signer = nil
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
	group.SetServeAudit(func(e audit.Event) error {
		e.Caller = &caller
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.ctx.Err() != nil {
			return b.ctx.Err()
		}
		if err := b.writeAudit(e); err != nil {
			return err
		}
		b.markUse(name)
		return nil
	})
	return group
}

func sameSSHItem(a, b config.Item) bool {
	return a.Kind == "ssh-group" && b.Kind == "ssh-group" && a.Mode == b.Mode && a.Storage == b.Storage && a.Ref == b.Ref && a.Uses == b.Uses
}

func (b *broker) sshKeyMatches(name string, pub ssh.PublicKey) bool {
	current := b.publicKey(name)
	return current != nil && pub != nil && bytes.Equal(current.Marshal(), pub.Marshal())
}

func (b *broker) acquireSSH(name string, item config.Item, pub ssh.PublicKey, c *net.UnixConn) (ssh.Signer, string) {
	b.mu.Lock()
	if b.ctx.Err() != nil || !sameSSHItem(b.items.Items[name], item) || !b.sshKeyMatches(name, pub) {
		b.mu.Unlock()
		return nil, "locked"
	}
	var once *waiter
	if item.Mode == "per-use" {
		if b.nwait >= min(3, b.cfg.MaxWaiters) {
			b.mu.Unlock()
			return nil, "not_approved"
		}
		if time.Now().Before(b.store.DeniedUntil("", "ssh-sign "+name)) {
			b.mu.Unlock()
			return nil, "denied"
		}
		row, err := b.store.AddPending(store.Pending{Kind: store.KindAction, Action: "ssh-sign " + name, Reason: "SSH authentication", DenyKey: "ssh-sign " + name, Sensitive: true, Waiting: 1})
		if err != nil {
			b.mu.Unlock()
			return nil, "internal"
		}
		b.nwait++
		defer b.releaseWaitSlot()
		once = b.addWaiter(row)
		defer b.releaseWaiter(row.ID, once)
		timeout := min(b.cfg.WaitMax, 5*time.Minute)
		b.notify(row, true)
		b.mu.Unlock()
		ctx, cancel := sshWaitContext(b.ctx, c)
		defer cancel()
		if r := waitFor(ctx, timeout, once); r.Word != "" {
			return nil, r.Word
		}
		b.mu.Lock()
		if ctx.Err() != nil || !sameSSHItem(b.items.Items[name], item) || !b.sshKeyMatches(name, pub) {
			b.mu.Unlock()
			return nil, "locked"
		}
	}
	defer b.mu.Unlock()
	defer b.lockIdle()
	if item.Mode != "per-use" && !b.grants.ItemUnlocked(name) {
		return nil, "locked"
	}
	key, err := b.sshSigner(item)
	if err != nil {
		return nil, "key-unavailable"
	}
	if !bytes.Equal(key.PublicKey().Marshal(), pub.Marshal()) {
		return nil, "key-unavailable"
	}
	switch item.Mode {
	case "per-use":
		if !b.grants.UseOnce(once.key) {
			return nil, "expired"
		}
		delete(b.onceKeys, once.key)
	case "budget":
		if !b.grants.UseBudget(name) {
			return nil, "locked"
		}
	default:
		if !b.grants.ItemUnlocked(name) {
			return nil, "expired"
		}
	}
	return key, ""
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
	p, err := os.ReadFile(filepath.Join(b.stateDir, "ssh-"+name+".pub"))
	if err != nil {
		return nil
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(p)
	if err != nil {
		return nil
	}
	return key
}

func (b *broker) sshSigner(item config.Item) (ssh.Signer, error) {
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
		data, err = b.runner(b.cfg).Read(b.ctx, token, item.Ref)
	} else {
		data, err = b.seal.Get(sealedSSHName(item.Name))
	}
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return ssh.ParsePrivateKey(data)
}

func (b *broker) enrollSSH(req AdminRequest) (string, error) {
	name := req.Args[0]
	item, ok := b.items.Items[name]
	if !ok || item.Kind != "ssh-group" || item.Storage == "vault" {
		return "", errors.New("no such sealed SSH group")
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
	if err = b.enrollmentKey(); err != nil {
		return "", err
	}
	defer b.lockIdle()
	if err = b.seal.Put(sealedSSHName(name), data); err != nil {
		return "", err
	}
	pub := ssh.MarshalAuthorizedKey(signer.PublicKey())
	if err = b.writeSSHKey(name, pub); err != nil {
		return "", err
	}
	b.grants.Lock(name)
	b.log(audit.Event{Type: map[bool]string{true: "key-generate", false: "key-import"}[req.Op == "ssh-new"], Item: name, Result: "ok"})
	if req.Op == "ssh-new" {
		return string(pub), nil
	}
	return "", nil
}

func (b *broker) writeSSHKey(name string, pub []byte) error {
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
	return os.Rename(f.Name(), filepath.Join(b.stateDir, "ssh-"+name+".pub"))
}

func sealedSSHName(name string) string {
	id := sha256.Sum256([]byte(name))
	return fmt.Sprintf("ssh-%x", id[:24])
}
