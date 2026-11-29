package sshagent

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dszp/agent-gate/broker/internal/audit"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type fixture struct {
	g      *Group
	client agent.ExtendedAgent
	pub    ssh.PublicKey
	open   *bool
	events func() []audit.Event
}

func setup(t *testing.T, signer ssh.Signer) *fixture {
	t.Helper()
	unlocked := true
	var mu sync.Mutex
	var evs []audit.Event
	g := NewGroup("deploy",
		func() (ssh.Signer, error) { return signer, nil },
		func() bool { mu.Lock(); defer mu.Unlock(); return unlocked },
		func(e audit.Event) { mu.Lock(); defer mu.Unlock(); evs = append(evs, e) },
	)
	c, s := net.Pipe()
	t.Cleanup(func() { c.Close(); s.Close() })
	go agent.ServeAgent(g, s)
	f := &fixture{g: g, client: agent.NewClient(c), pub: signer.PublicKey()}
	f.open = &unlocked
	f.events = func() []audit.Event { mu.Lock(); defer mu.Unlock(); return append([]audit.Event(nil), evs...) }
	return f
}

func edSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, _ := Generate()
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestLockedListsNothing(t *testing.T) {
	f := setup(t, edSigner(t))
	*f.open = false
	keys, err := f.client.List()
	if err != nil || len(keys) != 0 {
		t.Fatalf("locked List = %v, %v; want empty, nil", keys, err)
	}
	*f.open = true
	keys, err = f.client.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("unlocked List = %v, %v; want 1 key", keys, err)
	}
}

func TestUnlockedSignsAndLogs(t *testing.T) {
	f := setup(t, edSigner(t))
	data := []byte("challenge")
	sig, err := f.client.Sign(f.pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.pub.Verify(data, sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	evs := f.events()
	if len(evs) != 1 {
		t.Fatalf("events = %d, want 1", len(evs))
	}
	e := evs[0]
	if e.Type != "ssh-sign" || e.Item != "deploy" || e.Result != "served" {
		t.Errorf("event = %+v", e)
	}
	if !strings.Contains(e.Detail, "fp="+ssh.FingerprintSHA256(f.pub)) || !strings.Contains(e.Detail, "data=9 bytes") {
		t.Errorf("detail = %q", e.Detail)
	}
}

func TestCannotAddOrExport(t *testing.T) {
	f := setup(t, edSigner(t))
	priv, _ := Generate()
	if err := f.client.Add(agent.AddedKey{PrivateKey: priv}); err == nil {
		t.Error("Add succeeded")
	}
	if err := f.client.Remove(f.pub); err == nil {
		t.Error("Remove succeeded")
	}
	if err := f.client.RemoveAll(); err == nil {
		t.Error("RemoveAll succeeded")
	}
	if err := f.client.Lock([]byte("x")); err == nil {
		t.Error("Lock succeeded")
	}
	if err := f.client.Unlock([]byte("x")); err == nil {
		t.Error("Unlock succeeded")
	}
	// Client.Signers is built on List, so Group.Signers itself is covered by
	// TestDirectMethodErrors.
	if _, err := f.client.Extension("query", nil); err == nil {
		t.Error("Extension succeeded")
	}
}

func TestDirectMethodErrors(t *testing.T) {
	g := NewGroup("g", func() (ssh.Signer, error) { return nil, nil }, func() bool { return true }, func(audit.Event) {})
	if _, err := g.Signers(); err == nil || err.Error() != "not supported" {
		t.Errorf("Signers err = %v", err)
	}
	if err := g.Add(agent.AddedKey{}); err == nil || err.Error() != "not supported" {
		t.Errorf("Add err = %v", err)
	}
	if _, err := g.Extension("x", nil); err != agent.ErrExtensionUnsupported {
		t.Errorf("Extension err = %v", err)
	}
}

func TestRelockStopsSigning(t *testing.T) {
	f := setup(t, edSigner(t))
	if _, err := f.client.Sign(f.pub, []byte("a")); err != nil {
		t.Fatal(err)
	}
	*f.open = false
	if _, err := f.client.Sign(f.pub, []byte("b")); err == nil {
		t.Fatal("Sign succeeded while locked")
	}
	evs := f.events()
	if len(evs) != 2 {
		t.Fatalf("events = %d, want 2", len(evs))
	}
	if r := evs[1]; r.Type != "ssh-sign" || r.Result != "refused" || r.Word != "locked" || r.Item != "deploy" {
		t.Errorf("refusal event = %+v", r)
	}
}

func TestSignRejectsUnknownKey(t *testing.T) {
	f := setup(t, edSigner(t))
	other := edSigner(t)
	if _, err := f.client.Sign(other.PublicKey(), []byte("x")); err == nil {
		t.Fatal("signed with a key the group does not hold")
	}
}

func TestRSAFlagsHonored(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	f := setup(t, s)
	data := []byte("rsa data")
	for flag, alg := range map[agent.SignatureFlags]string{
		agent.SignatureFlagRsaSha256: ssh.KeyAlgoRSASHA256,
		agent.SignatureFlagRsaSha512: ssh.KeyAlgoRSASHA512,
	} {
		sig, err := f.client.SignWithFlags(f.pub, data, flag)
		if err != nil {
			t.Fatalf("flag %d: %v", flag, err)
		}
		if sig.Format != alg {
			t.Errorf("flag %d: format %q, want %q", flag, sig.Format, alg)
		}
		if err := f.pub.Verify(data, sig); err != nil {
			t.Errorf("flag %d: verify: %v", flag, err)
		}
	}
	evs := f.events()
	if len(evs) != 2 || !strings.Contains(evs[0].Detail+evs[1].Detail, "alg=rsa-sha2-") {
		t.Errorf("events = %+v", evs)
	}
}

func TestImportEncryptedKey(t *testing.T) {
	priv, _ := Generate()
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("hunter2-test"))
	if err != nil {
		t.Fatal(err)
	}
	pem := marshal(blk)
	if _, err := ParseImport(pem, []byte("hunter2-test")); err != nil {
		t.Fatalf("right passphrase: %v", err)
	}
	_, err = ParseImport(pem, []byte("wrong-pass-xyz"))
	if err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if strings.Contains(err.Error(), "wrong-pass-xyz") || strings.Contains(err.Error(), "hunter2-test") {
		t.Errorf("error leaks passphrase: %v", err)
	}
	if _, err := ParseImport(pem, nil); err == nil {
		t.Error("encrypted key parsed with no passphrase")
	}
}

func TestImportUnencrypted(t *testing.T) {
	priv, _ := Generate()
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ParseImport(marshal(blk), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cs.Public() == nil {
		t.Error("no public key")
	}
}

func TestServeOverUnixSocket(t *testing.T) {
	s := edSigner(t)
	g := NewGroup("deploy", func() (ssh.Signer, error) { return s, nil }, func() bool { return true }, func(audit.Event) {})
	sock := filepath.Join(t.TempDir(), "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { Serve(l, g); close(done) }()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	c := agent.NewClient(conn)
	sig, err := c.Sign(s.PublicKey(), []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublicKey().Verify([]byte("hi"), sig); err != nil {
		t.Fatal(err)
	}
	l.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after listener closed")
	}
}

func marshal(b *pem.Block) []byte { return pem.EncodeToMemory(b) }
