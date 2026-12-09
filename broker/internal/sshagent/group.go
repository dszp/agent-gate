// Package sshagent serves one ssh-agent per key group. A group signs while
// it is unlocked and never adds, lists-while-locked, or exports key material
// through the socket.
package sshagent

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"github.com/dszp/agent-gate/broker/internal/knob"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var (
	errLocked       = errors.New("locked")
	errNotSupported = errors.New("not supported")
)

// Group is a read-only ssh agent for one key group.
type Group struct {
	name       string
	pub        ssh.PublicKey
	listable   func() bool
	acquire    func(SignRequest) (string, error)
	key        func() (ssh.Signer, error)
	log        func(audit.Event)
	serveAudit func(audit.Event) error
	signGuard  func() (check func() error, done func(), err error)
}

var _ agent.ExtendedAgent = (*Group)(nil)

// NewGroup builds the agent for group name, which holds the key whose public
// half is pub.
//
// listable reports whether List should advertise pub (the group is unlocked);
// it never touches the private key. acquire is the daemon's single gate for
// one signature: it checks the grant, decrements any budget atomically, and
// may block for per-use approval. On refusal it returns a short audit word
// (such as "locked" or "budget") and an error. Only after acquire succeeds is
// key called, and its signer is dropped when that Sign returns.
//
// log receives each signing event (Type "ssh-sign", Item = group name). The
// group does not know who is on the other end of the socket, so events carry
// no Caller; the daemon's log wrapper fills it from the connection's peer
// credentials.
// SignRequest is what a userauth signature would authenticate, parsed from
// the data before acquire runs. Both fields are client-supplied.
type SignRequest struct {
	User    string // remote user name
	HostKey string // SHA256 fingerprint of the server host key (hostbound auth only)
}

func NewGroup(name string, pub ssh.PublicKey, listable func() bool, acquire func(SignRequest) (string, error), key func() (ssh.Signer, error), log func(audit.Event)) *Group {
	return &Group{name: name, pub: pub, listable: listable, acquire: acquire, key: key, log: log}
}

// SetServeAudit must be called before serving the group. A signature is
// withheld if this callback cannot confirm the audit append.
func (g *Group) SetServeAudit(write func(audit.Event) error) {
	g.serveAudit = write
}

// SetSignGuard protects both signing and the served audit with one authorization.
func (g *Group) SetSignGuard(guard func() (check func() error, done func(), err error)) {
	g.signGuard = guard
}

// List advertises the group's public key, or nothing while not listable so
// ssh moves on to its next identity instead of failing.
func (g *Group) List() ([]*agent.Key, error) {
	if g.pub == nil || !g.listable() {
		return nil, nil
	}
	return []*agent.Key{{Format: g.pub.Type(), Blob: g.pub.Marshal(), Comment: g.name}}, nil
}

// Sign signs data with the group's key.
func (g *Group) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return g.SignWithFlags(key, data, 0)
}

func (g *Group) refuse(word string, err error) (*ssh.Signature, error) {
	g.log(audit.Event{Type: "ssh-sign", Item: g.name, Result: "refused", Word: word})
	return nil, err
}

// SignWithFlags signs an SSH userauth request, honoring rsa-sha2-256/512
// flags for RSA keys. Order: key match, payload check, acquire, key fetch.
func (g *Group) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (result *ssh.Signature, resultErr error) {
	if g.pub == nil || !bytes.Equal(key.Marshal(), g.pub.Marshal()) {
		return g.refuse("unknown-key", errors.New("unknown key"))
	}
	user, host, err := parseUserauth(data, g.pub, flags)
	if err != nil {
		return g.refuse("not-userauth", err)
	}
	if word, err := g.acquire(SignRequest{User: user, HostKey: host}); err != nil {
		return g.refuse(word, err)
	}
	s, err := g.key()
	if err != nil {
		return g.refuse("key-unavailable", err)
	}
	check, release := func() error { return nil }, func() {}
	if g.signGuard != nil {
		check, release, err = g.signGuard()
		if err != nil {
			return g.refuse("locked", err)
		}
	}
	defer func() {
		release()
		if resultErr != nil {
			g.log(audit.Event{Type: "ssh-sign", Item: g.name, Result: "refused", Word: "sign-failed"})
		}
	}()
	if err := check(); err != nil {
		return nil, err
	}
	sig, err := signWith(s, data, flags)
	if err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("fp=%s alg=%s data=%d bytes user=%q", ssh.FingerprintSHA256(g.pub), sig.Format, len(data), user)
	if host != "" {
		detail += " host=" + host
	}
	event := audit.Event{Type: "ssh-sign", Item: g.name, Result: "served", Detail: detail}
	if g.serveAudit != nil {
		if err := g.serveAudit(event); err != nil {
			return nil, errors.New("signature audit failed")
		}
	} else {
		g.log(event)
	}
	if err := check(); err != nil {
		return nil, err
	}
	return sig, nil
}

// parseUserauth checks that data is an SSH_MSG_USERAUTH_REQUEST (RFC 4252
// section 7) with a signature, naming pub, and returns the remote user. Two
// methods are accepted: "publickey", and OpenSSH's hostbound variant
// "publickey-hostbound-v00@openssh.com", which appends the server host key as
// one more string after the key blob; that host key's SHA256 fingerprint is
// returned. The algorithm string must agree with the key type and, for RSA,
// with the signature flags. Anything else (git commit signing, SSHSIG, an
// arbitrary blob) is refused so the agent cannot be used as a signing oracle.
// maxUser bounds the remote user name. It is shown on the approval page and
// persisted with the pending row; real user names are far shorter.
const maxUser = 64

func parseUserauth(data []byte, pub ssh.PublicKey, flags agent.SignatureFlags) (user, hostFP string, err error) {
	bad := errors.New("not an ssh userauth request")
	r := data
	str := func() ([]byte, bool) {
		if len(r) < 4 {
			return nil, false
		}
		n := binary.BigEndian.Uint32(r)
		if uint64(n) > uint64(len(r)-4) {
			return nil, false
		}
		v := r[4 : 4+n]
		r = r[4+n:]
		return v, true
	}
	if sid, ok := str(); !ok || len(sid) == 0 { // session id; OpenSSH refuses an empty one
		return "", "", bad
	}
	if len(r) < 1 || r[0] != 50 {
		return "", "", bad
	}
	r = r[1:]
	u, ok := str()
	if !ok || len(u) > maxUser {
		return "", "", bad
	}
	service, ok := str()
	if !ok || string(service) != "ssh-connection" {
		return "", "", bad
	}
	method, ok := str()
	if !ok {
		return "", "", bad
	}
	hostbound := false
	switch string(method) {
	case "publickey":
	case "publickey-hostbound-v00@openssh.com":
		hostbound = true
	default:
		return "", "", bad
	}
	if len(r) < 1 || r[0] != 1 {
		return "", "", bad
	}
	r = r[1:]
	alg, ok := str()
	if !ok || !algAgrees(string(alg), pub, flags) {
		return "", "", bad
	}
	blob, ok := str()
	if !ok || !bytes.Equal(blob, pub.Marshal()) {
		return "", "", bad
	}
	if hostbound {
		hk, ok := str()
		if !ok {
			return "", "", bad
		}
		hpub, err := ssh.ParsePublicKey(hk)
		if err != nil {
			return "", "", bad
		}
		hostFP = ssh.FingerprintSHA256(hpub)
	}
	if len(r) != 0 {
		return "", "", bad
	}
	return string(u), hostFP, nil
}

// algAgrees reports whether the userauth algorithm name matches the key type
// and, for RSA, the flags the client sent with the sign request.
func algAgrees(alg string, pub ssh.PublicKey, flags agent.SignatureFlags) bool {
	if pub.Type() != ssh.KeyAlgoRSA {
		return alg == pub.Type()
	}
	switch alg {
	case ssh.KeyAlgoRSASHA256:
		return flags == agent.SignatureFlagRsaSha256
	case ssh.KeyAlgoRSASHA512:
		return flags == agent.SignatureFlagRsaSha512
	case ssh.KeyAlgoRSA:
		return flags == 0
	}
	return false
}

func signWith(s ssh.Signer, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if s.PublicKey().Type() != ssh.KeyAlgoRSA {
		return s.Sign(rand.Reader, data)
	}
	alg := ssh.KeyAlgoRSA
	switch {
	case flags&agent.SignatureFlagRsaSha256 != 0 && flags&agent.SignatureFlagRsaSha512 != 0:
		return nil, errors.New("conflicting signature flags")
	case flags&agent.SignatureFlagRsaSha256 != 0:
		alg = ssh.KeyAlgoRSASHA256
	case flags&agent.SignatureFlagRsaSha512 != 0:
		alg = ssh.KeyAlgoRSASHA512
	}
	as, ok := s.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("signer does not support algorithm selection")
	}
	return as.SignWithAlgorithm(rand.Reader, data, alg)
}

func (g *Group) Add(agent.AddedKey) error                 { return errNotSupported }
func (g *Group) Remove(ssh.PublicKey) error               { return errNotSupported }
func (g *Group) RemoveAll() error                         { return errNotSupported }
func (g *Group) Lock([]byte) error                        { return errNotSupported }
func (g *Group) Unlock([]byte) error                      { return errNotSupported }
func (g *Group) Signers() ([]ssh.Signer, error)           { return nil, errNotSupported }
func (g *Group) Extension(string, []byte) ([]byte, error) { return nil, agent.ErrExtensionUnsupported }

// Generate makes a new ed25519 key pair.
func Generate() (ed25519.PrivateKey, ssh.PublicKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return priv, sp
}

// ParseImport parses an OpenSSH or PEM private key. An empty passphrase is
// accepted for unencrypted keys. Errors never include the passphrase.
func ParseImport(pem, passphrase []byte) (crypto.Signer, error) {
	var raw any
	var err error
	if len(passphrase) == 0 {
		raw, err = ssh.ParseRawPrivateKey(pem)
	} else {
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(pem, passphrase)
	}
	if err != nil {
		var missing *ssh.PassphraseMissingError
		switch {
		case errors.As(err, &missing):
			return nil, errors.New("key is encrypted: passphrase required")
		case len(passphrase) > 0:
			return nil, errors.New("cannot decrypt key: wrong passphrase or unsupported key")
		}
		return nil, errors.New("cannot parse private key")
	}
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		return *k, nil
	case crypto.Signer:
		return k, nil
	}
	return nil, fmt.Errorf("unsupported key type %T", raw)
}

// Limits on agent connections. The first three are knobs so tests can shrink
// them: connection goroutines outlive Serve's caller and keep reading them.
var (
	idleTimeout    = knob.New(60 * time.Second)
	maxLifetime    = knob.New(5 * time.Minute)
	maxConns       = knob.New(32)
	maxFrame       = uint32(64 << 10)
	acceptBackoff0 = 5 * time.Millisecond
	acceptBackoffN = time.Second
)

// Serve answers agent requests on l, one goroutine per connection, until l is
// closed. At most maxConns connections run at once; extras are closed at
// once. Accept errors other than a closed listener (EMFILE, say) are retried
// with backoff, so one bad moment does not kill the agent.
func Serve(l net.Listener, g *Group) {
	ServeGroups(l, func(net.Conn) *Group { return g })
}

// ServeGroups provides each connection with its own peer identity and grant state.
func ServeGroups(l net.Listener, group func(net.Conn) *Group) {
	sem := make(chan struct{}, maxConns.Get())
	delay := time.Duration(0)
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if delay == 0 {
				delay = acceptBackoff0
			} else if delay *= 2; delay > acceptBackoffN {
				delay = acceptBackoffN
			}
			time.Sleep(delay)
			continue
		}
		delay = 0
		select {
		case sem <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-sem; c.Close() }()
			g := group(c)
			if g == nil {
				return
			}
			ic := &idleConn{Conn: c, end: time.Now().Add(maxLifetime.Get())}
			_ = agent.ServeAgent(g, struct {
				io.Reader
				io.Writer
			}{&frameReader{r: ic}, ic})
		}()
	}
}

// idleConn pushes the deadline out before every read and write, capped at an
// absolute connection lifetime, so a client trickling bytes cannot hold a
// slot forever.
type idleConn struct {
	net.Conn
	end time.Time
}

func (c *idleConn) arm() {
	d := time.Now().Add(idleTimeout.Get())
	if d.After(c.end) {
		d = c.end
	}
	_ = c.Conn.SetDeadline(d)
}

func (c *idleConn) Read(p []byte) (int, error)  { c.arm(); return c.Conn.Read(p) }
func (c *idleConn) Write(p []byte) (int, error) { c.arm(); return c.Conn.Write(p) }

var errFrameTooBig = errors.New("agent request too large")

// frameReader tracks agent framing (uint32 length, then payload) and fails the
// stream when a request announces more than maxFrame bytes, before
// ServeAgent allocates a buffer of that size.
type frameReader struct {
	r      io.Reader
	hdr    [4]byte
	hdrN   int
	remain uint32
}

func (f *frameReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if f.remain > 0 {
		if uint32(len(p)) > f.remain {
			p = p[:f.remain]
		}
		n, err := f.r.Read(p)
		f.remain -= uint32(n)
		return n, err
	}
	n, err := f.r.Read(p[:min(len(p), 4-f.hdrN)])
	copy(f.hdr[f.hdrN:], p[:n])
	f.hdrN += n
	if f.hdrN == 4 {
		f.hdrN = 0
		f.remain = binary.BigEndian.Uint32(f.hdr[:])
		if f.remain > maxFrame {
			return 0, errFrameTooBig
		}
	}
	return n, err
}
