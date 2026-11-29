// Package sshagent serves one ssh-agent per key group. A group signs while
// it is unlocked and never adds, lists-while-locked, or exports key material
// through the socket.
package sshagent

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// idleTimeout bounds how long Serve waits on a silent connection.
const idleTimeout = 60 * time.Second

var (
	errLocked       = errors.New("locked")
	errNotSupported = errors.New("not supported")
)

// Group is a read-only ssh agent for one key group.
type Group struct {
	name     string
	key      func() (ssh.Signer, error)
	unlocked func() bool
	log      func(audit.Event)
}

var _ agent.ExtendedAgent = (*Group)(nil)

// NewGroup builds the agent for group name.
//
// key is called once per List or Sign and its signer is dropped when that call
// returns; the daemon implements it by unsealing the key while the group is
// unlocked. unlocked reports the group's current grant state.
//
// log receives each signing event (Type "ssh-sign", Item = group name). The
// group does not know who is on the other end of the socket, so events carry
// no Caller; the daemon's log wrapper fills it from the connection's peer
// credentials.
func NewGroup(name string, key func() (ssh.Signer, error), unlocked func() bool, log func(audit.Event)) *Group {
	return &Group{name: name, key: key, unlocked: unlocked, log: log}
}

// List returns the group's key, or an empty list while locked so ssh moves on
// to its next identity instead of failing.
func (g *Group) List() ([]*agent.Key, error) {
	if !g.unlocked() {
		return nil, nil
	}
	s, err := g.key()
	if err != nil {
		return nil, err
	}
	pub := s.PublicKey()
	return []*agent.Key{{Format: pub.Type(), Blob: pub.Marshal(), Comment: g.name}}, nil
}

// Sign signs data with the group's key.
func (g *Group) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return g.SignWithFlags(key, data, 0)
}

// SignWithFlags signs data, honoring rsa-sha2-256/512 flags for RSA keys.
func (g *Group) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if !g.unlocked() {
		g.log(audit.Event{Type: "ssh-sign", Item: g.name, Result: "refused", Word: "locked"})
		return nil, errLocked
	}
	s, err := g.key()
	if err != nil {
		return nil, err
	}
	pub := s.PublicKey()
	if string(pub.Marshal()) != string(key.Marshal()) {
		return nil, errors.New("unknown key")
	}
	sig, err := signWith(s, data, flags)
	if err != nil {
		return nil, err
	}
	g.log(audit.Event{
		Type:   "ssh-sign",
		Item:   g.name,
		Result: "served",
		Detail: fmt.Sprintf("fp=%s alg=%s data=%d bytes", ssh.FingerprintSHA256(pub), sig.Format, len(data)),
	})
	return sig, nil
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

// Serve answers agent requests on l, one goroutine per connection, until l is
// closed. A connection idle for 60 seconds is dropped.
func Serve(l net.Listener, g *Group) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = agent.ServeAgent(g, &idleConn{Conn: c})
		}()
	}
}

// idleConn pushes the deadline out before every read and write, so the
// timeout measures inactivity rather than connection age.
type idleConn struct{ net.Conn }

func (c *idleConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(idleTimeout))
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(idleTimeout))
	return c.Conn.Write(p)
}
